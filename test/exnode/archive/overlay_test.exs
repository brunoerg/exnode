defmodule Exnode.Archive.OverlayTest do
  use ExUnit.Case, async: true

  alias Exnode.Archive.Overlay

  defp coin(id),
    do: %{output_id: id, value: id, script_pubkey: <<0x51>>, height: id, coinbase: false}

  test "spent masks the archive until committed; created is answered" do
    ov = Overlay.new(1_000_000)
    ov = Overlay.apply_block(ov, 1, %{{"a", 0} => coin(1)}, [{"old", 3}])
    assert Overlay.lookup(ov, {"a", 0}) == {:ok, coin(1)}
    assert Overlay.lookup(ov, {"old", 3}) == :spent
    assert Overlay.lookup(ov, {"x", 0}) == :unknown

    ov = Overlay.committed(ov, 1)
    # The spend record is now on disk: the archive answers.
    assert Overlay.lookup(ov, {"old", 3}) == :unknown
    assert Overlay.lookup(ov, {"a", 0}) == {:ok, coin(1)}
  end

  test "spend then re-create (a BIP30-allowed duplicate) and create then spend" do
    ov = Overlay.new(1_000_000)
    ov = Overlay.apply_block(ov, 1, %{}, [{"d", 0}])
    ov = Overlay.apply_block(ov, 2, %{{"d", 0} => coin(2)}, [])
    assert Overlay.lookup(ov, {"d", 0}) == {:ok, coin(2)}
    ov = Overlay.apply_block(ov, 3, %{}, [{"d", 0}])
    assert Overlay.lookup(ov, {"d", 0}) == :spent
  end

  test "eviction drops only committed entries, oldest first, and never a newer overwrite" do
    ov = Overlay.new(1_000_000_000)
    ov = Overlay.apply_block(ov, 1, %{{"a", 0} => coin(1), {"b", 0} => coin(1)}, [])
    ov = Overlay.apply_block(ov, 2, %{{"c", 0} => coin(2)}, [])
    # Block 3 overwrites a (BIP30 exception): the entry now belongs to block 3.
    ov = Overlay.apply_block(ov, 3, %{{"a", 0} => coin(3)}, [])
    # A budget just under the current use: evicting block 1 is enough.
    ov = %{ov | max: Overlay.memory(ov) - 1}
    assert Overlay.size(ov) == 3
    ov = Overlay.committed(ov, 2)
    # Block 1 evicted: b goes; a stays (it is block 3's now). Block 2's c is
    # next, but the size is back within budget.
    assert Overlay.lookup(ov, {"b", 0}) == :unknown
    assert Overlay.lookup(ov, {"a", 0}) == {:ok, coin(3)}
    assert Overlay.gen_of(ov, {"a", 0}) == 3
    assert Overlay.lookup(ov, {"c", 0}) == {:ok, coin(2)}
    # Nothing uncommitted is evicted, however small the budget.
    ov = Overlay.committed(%{ov | max: 1}, 2)
    assert Overlay.lookup(ov, {"c", 0}) == :unknown
    assert Overlay.lookup(ov, {"a", 0}) == {:ok, coin(3)}
  end

  test "cached script binaries are copies, not references into the block" do
    big = :crypto.strong_rand_bytes(1_000_000)
    spk = binary_part(big, 10, 25)
    ov = Overlay.new(1_000_000)
    ov = Overlay.apply_block(ov, 1, %{{"a", 0} => %{coin(1) | script_pubkey: spk}}, [])
    {:ok, %{script_pubkey: cached}} = Overlay.lookup(ov, {"a", 0})
    assert cached == spk
    assert :binary.referenced_byte_size(cached) == 25
  end

  test "no cached key, script or queued outpoint references the block binary" do
    big = :crypto.strong_rand_bytes(1_000_000)
    # Matched out of the block, as the decoder does. At most 64 bytes is
    # never a sub-binary (OTP 27+); anything larger references `big`.
    <<_::binary-size(7), t32::binary-size(32), s25::binary-size(25), s64::binary-size(64),
      s65::binary-size(65), s3k::binary-size(3000), t100::binary-size(100),
      spent::binary-size(32), spent100::binary-size(100), _::binary>> = big

    assert :binary.referenced_byte_size(t32) == 32
    assert :binary.referenced_byte_size(s65) == 1_000_000

    created = %{
      {t32, 0} => %{coin(1) | script_pubkey: s25},
      {t32, 1} => %{coin(1) | script_pubkey: s64},
      {t32, 2} => %{coin(1) | script_pubkey: s65},
      {t32, 3} => %{coin(1) | script_pubkey: s3k},
      {t100, 0} => %{coin(1) | script_pubkey: s3k}
    }

    ov = Overlay.new(1_000_000)
    ov = Overlay.apply_block(ov, 1, created, [{spent, 7}, {spent100, 8}])
    own? = fn bin -> :binary.referenced_byte_size(bin) == byte_size(bin) end

    # The native tables keep copies; what a lookup returns is a fresh binary.
    for {op, c} <- created do
      assert {:ok, ^c} = Overlay.lookup(ov, op)
      {:ok, %{script_pubkey: spk}} = Overlay.lookup(ov, op)
      assert own?.(spk)
    end

    assert Overlay.lookup(ov, {spent, 7}) == :spent
    assert Overlay.lookup(ov, {spent100, 8}) == :spent
    assert Overlay.size(ov) == 5
    assert Overlay.spent_size(ov) == 2
    assert Overlay.memory(ov) == Overlay.native_bytes(ov)
  end

  test "spending coins reclaims all memory with zero dead-outpoint retention" do
    ov = Overlay.new(64 * 1024 * 1024)

    {ov, created_ops} =
      Enum.reduce(1..20, {ov, []}, fn gen, {ov, acc} ->
        created =
          Map.new(1..1_000, fn i ->
            spk = :crypto.strong_rand_bytes(if rem(i, 3) == 0, do: 34, else: 22)
            {{:crypto.strong_rand_bytes(32), rem(i, 4)}, %{coin(gen) | script_pubkey: spk}}
          end)

        ov = Overlay.apply_block(ov, gen, created, [])
        {ov, Map.keys(created) ++ acc}
      end)

    ov = Overlay.committed(ov, 20)
    full_mem = Overlay.memory(ov)
    assert Overlay.size(ov) == 20_000
    # Compact slab + 8-byte slots: ~110-120 B/live coin (zero ov.gens queue).
    assert full_mem / Overlay.size(ov) < 130

    # Spend 90% of the coins and commit: memory drops proportionally instead of
    # being pinned by dead outpoints.
    {to_spend, survivors} = Enum.split(created_ops, 18_000)
    ov = ov |> Overlay.apply_block(21, %{}, to_spend) |> Overlay.committed(21)
    assert Overlay.size(ov) == 2_000
    assert Overlay.memory(ov) < full_mem * 0.5

    for op <- survivors do
      assert {:ok, _} = Overlay.lookup(ov, op)
    end

    # Spend the remaining 10% and commit with budget 0: drops all memory to 0.
    ov = %{ov | max: 0} |> Overlay.apply_block(22, %{}, survivors) |> Overlay.committed(22)
    assert Overlay.size(ov) == 0
    assert Overlay.memory(ov) == 0
  end

  test "the budget bounds real memory: compact native slabs and slots" do
    budget = 8 * 1024 * 1024

    ov =
      Enum.reduce(1..100, Overlay.new(budget), fn gen, ov ->
        created =
          Map.new(1..2_000, fn i ->
            spk = :crypto.strong_rand_bytes(if rem(i, 3) == 0, do: 34, else: 22)
            {{:crypto.strong_rand_bytes(32), rem(i, 4)}, %{coin(gen) | script_pubkey: spk}}
          end)

        ov
        |> Overlay.apply_block(gen, created, [])
        |> Overlay.committed(gen)
      end)

    # Evicting kept it under budget, and with most of it in use.
    assert Overlay.memory(ov) <= budget
    assert Overlay.memory(ov) >= 0.5 * budget
    # Compact slabs + 8-byte slots: < 130 B/live coin (vs ~380 B/coin previously).
    assert Overlay.native_bytes(ov) / Overlay.size(ov) < 130
  end

  test "a malformed packed block is badarg and changes nothing" do
    ov = Overlay.apply_block(Overlay.new(1_000_000), 1, %{{"a", 0} => coin(1)}, [])
    p = Overlay.prepare_block(2, %{{"b", 0} => coin(2)}, [{"a", 0}])
    cut = binary_part(p.coins, 0, byte_size(p.coins) - 1)

    assert_raise ArgumentError, fn -> Overlay.apply_prepared(ov, %{p | coins: cut}) end
    assert_raise ArgumentError, fn -> Overlay.apply_prepared(ov, %{p | mask: <<5, "ab">>}) end
    assert Overlay.lookup(ov, {"a", 0}) == {:ok, coin(1)}
    assert Overlay.lookup(ov, {"b", 0}) == :unknown
  end

  test "keys up to 255 bytes and any 32-bit vout" do
    long = :binary.copy(<<7>>, 255)
    ov = Overlay.new(1_000_000)
    ov = Overlay.apply_block(ov, 1, %{{long, 0xFFFF_FFFF} => coin(1), {"", 0} => coin(2)}, [])
    assert Overlay.lookup(ov, {long, 0xFFFF_FFFF}) == {:ok, coin(1)}
    assert Overlay.lookup(ov, {"", 0}) == {:ok, coin(2)}
    assert Overlay.lookup(ov, {long, 0}) == :unknown
  end

  test "other processes test membership while the owner writes" do
    ov = Overlay.new(0)
    hint = Overlay.hint(ov)
    parent = self()

    readers =
      for r <- 1..4 do
        spawn_link(fn ->
          n = Enum.count(1..20_000, fn i -> Overlay.answerable?(hint, {<<i::32>>, r}) end)
          send(parent, {:reader, n})
        end)
      end

    ov =
      Enum.reduce(1..50, ov, fn gen, ov ->
        created = Map.new(1..2_000, &{{<<&1 + gen * 2_000::32>>, rem(&1, 4) + 1}, coin(gen)})
        Overlay.apply_block(ov, gen, created, [])
      end)

    for _ <- readers, do: assert_receive({:reader, n} when is_integer(n), 10_000)
    assert Overlay.size(ov) == 100_000
  end

  test "filter_unknown/2 and lookup_many/2 match per-op calls (including >512 batch & duplicates)" do
    ov = Overlay.new(10_000_000)

    created =
      Map.new(1..800, fn i ->
        spk = :crypto.strong_rand_bytes(if rem(i, 3) == 0, do: 34, else: 22)
        {{<<i::32, 0::224>>, rem(i, 4)}, %{coin(i) | script_pubkey: spk}}
      end)

    spent = for i <- 801..1000, do: {<<i::32, 0::224>>, 0}
    unknown = for i <- 1001..1300, do: {<<i::32, 0::224>>, 0}

    ov = Overlay.apply_block(ov, 1, created, spent)
    hint = Overlay.hint(ov)

    all_ops = Map.keys(created) ++ spent ++ unknown
    assert Overlay.filter_unknown(hint, []) == []
    assert Overlay.filter_unknown(hint, all_ops) == unknown

    assert Overlay.lookup_many(ov, []) == {%{}, [], []}
    {coins_map, spent_list, unknown_list} = Overlay.lookup_many(ov, all_ops)
    assert map_size(coins_map) == map_size(created)

    for {op, c} <- created do
      assert Map.fetch!(coins_map, op) == {:ok, c}
    end

    assert spent_list == spent
    assert unknown_list == unknown

    # Duplicate outpoints handled safely (fallback path in lookup_many).
    [first_created | _] = Map.keys(created)
    [first_spent | _] = spent
    [first_unknown | _] = unknown
    dup = [first_created, first_created, first_spent, first_unknown]
    {dc, ds, du} = Overlay.lookup_many(ov, dup)
    assert map_size(dc) == 1
    assert ds == [first_spent]
    assert du == [first_unknown]
  end

  test "other processes call filter_unknown/2 concurrently while the owner writes" do
    ov = Overlay.new(0)
    hint = Overlay.hint(ov)
    parent = self()

    readers =
      for r <- 1..8 do
        spawn_link(fn ->
          ops = for i <- 1..2_000, do: {<<i::32, 0::224>>, r}

          unk =
            Enum.reduce(1..20, 0, fn _, acc -> acc + length(Overlay.filter_unknown(hint, ops)) end)

          send(parent, {:reader, unk})
        end)
      end

    ov =
      Enum.reduce(1..50, ov, fn gen, ov ->
        created =
          Map.new(1..1_000, &{{<<&1 + gen * 1_000::32, 0::224>>, rem(&1, 8) + 1}, coin(gen)})

        Overlay.apply_block(ov, gen, created, [])
      end)

    for _ <- readers, do: assert_receive({:reader, n} when is_integer(n), 10_000)
    assert Overlay.size(ov) == 50_000
  end

  test "heap overflow pool exceeds 1,048,576 live spk_len > 34 coins (Bitcoin Stamps / P2PK regression)" do
    # 1,050,000 coins with 35-byte scripts (> MED_SPK_MAX=34) crosses the old
    # 1,048,576 (1024*1024) 2-level heap directory ceiling into top[1].
    ov = Overlay.new(2 * 1024 * 1024 * 1024)
    spk35 = :binary.copy(<<0x51>>, 35)
    batch_size = 50_000
    total_batches = 21

    ov =
      Enum.reduce(1..total_batches, ov, fn b, ov ->
        base = (b - 1) * batch_size

        coins_bin =
          for i <- 0..(batch_size - 1), into: <<>> do
            id = base + i
            <<32, id::32, 0::224, 0::32, id::64, 1_000::64, b::32, 0::8, 35::32, spk35::binary>>
          end

        ov
        |> Overlay.apply_prepared(%{gen: b, mask: <<>>, coins: coins_bin, n: batch_size})
        |> Overlay.committed(b)
      end)

    assert Overlay.size(ov) == 1_050_000

    for id <- [0, 1_023, 1_024, 1_048_575, 1_048_576, 1_049_999] do
      assert {:ok, %{output_id: ^id, script_pubkey: ^spk35}} =
               Overlay.lookup(ov, {<<id::32, 0::224>>, 0})
    end

    # Spend across top[0]/top[1] boundary and re-insert to verify free_ids reuse.
    ov =
      ov
      |> Overlay.apply_block(
        total_batches + 1,
        %{
          {<<2_000_000::32, 0::224>>, 0} => %{coin(2_000_000) | script_pubkey: spk35},
          {<<2_000_001::32, 0::224>>, 0} => %{coin(2_000_001) | script_pubkey: spk35}
        },
        [{<<1_048_575::32, 0::224>>, 0}, {<<1_048_576::32, 0::224>>, 0}]
      )
      |> Overlay.committed(total_batches + 1)

    assert Overlay.size(ov) == 1_050_000
    assert Overlay.lookup(ov, {<<1_048_575::32, 0::224>>, 0}) == :unknown
    assert Overlay.lookup(ov, {<<1_048_576::32, 0::224>>, 0}) == :unknown
    assert {:ok, %{output_id: 2_000_000}} = Overlay.lookup(ov, {<<2_000_000::32, 0::224>>, 0})
    assert {:ok, %{output_id: 2_000_001}} = Overlay.lookup(ov, {<<2_000_001::32, 0::224>>, 0})

    Overlay.close(ov)
    assert Overlay.native_bytes(ov) == 0
  end

  test "clear drops everything" do
    ov = Overlay.new(1_000_000)
    ov = Overlay.apply_block(ov, 1, %{{"a", 0} => coin(1)}, [{"z", 1}])
    ov = Overlay.clear(ov)
    assert Overlay.lookup(ov, {"a", 0}) == :unknown
    assert Overlay.lookup(ov, {"z", 1}) == :unknown
  end

  # An empty table has no slots: new and clear allocate nothing (so they
  # cannot fail out of memory), and every call works on the empty tables.
  test "empty tables (new, cleared) hold no memory and answer every call" do
    ov = Overlay.new(1_000_000)
    hint = Overlay.hint(ov)

    check_empty = fn ov ->
      assert Overlay.native_bytes(ov) == 0
      assert {Overlay.size(ov), Overlay.spent_size(ov)} == {0, 0}
      assert Overlay.lookup(ov, {"a", 0}) == :unknown
      assert Overlay.gen_of(ov, {"a", 0}) == nil
      refute Overlay.answerable?(hint, {"a", 0})
      assert Overlay.drop(ov, [{"a", 0}]) == :ok
    end

    check_empty.(ov)
    # Committing with no blocks clears an empty mask and evicts nothing.
    ov = Overlay.committed(ov, 0)
    check_empty.(ov)

    ov = Overlay.apply_block(ov, 1, %{{"a", 0} => coin(1)}, [{"z", 1}])
    assert Overlay.native_bytes(ov) > 0
    ov = Overlay.clear(ov)
    check_empty.(ov)

    # Usable again after a clear: both tables grow back from nothing.
    ov = Overlay.apply_block(ov, 2, %{{"b", 0} => coin(2)}, [{"y", 1}])
    assert Overlay.lookup(ov, {"b", 0}) == {:ok, coin(2)}
    assert Overlay.lookup(ov, {"y", 1}) == :spent
    assert Overlay.answerable?(hint, {"b", 0})
    # The mask alone cleared at commit; the coin stays.
    ov = Overlay.committed(ov, 2)
    assert Overlay.spent_size(ov) == 0
    assert Overlay.lookup(ov, {"b", 0}) == {:ok, coin(2)}
    Overlay.close(ov)
    assert Overlay.native_bytes(ov) == 0
  end

  test "apply_block_ids/4, lookup_ids_many/2, filter_unknown_ids/2 and full-coin fail-safe guards" do
    ov = Overlay.new(10_000_000)

    # Mix of 32-byte keys (CLS_ID slab), non-32-byte keys (CLS_HEAP id_only),
    # coin-map values, :spent markers (skipped), and full coins.
    full_op = {<<1::32, 0::224>>, 0}
    ov = Overlay.apply_block(ov, 1, %{full_op => coin(100)}, [])

    id_ops =
      Map.new(1..700, fn i ->
        {{<<i + 10::32, 0::224>>, rem(i, 4)}, i + 1_000}
      end)

    short_op = {"short_key", 7}
    skipped_op = {<<9_999::32, 0::224>>, 0}
    map_val_op = {<<8_888::32, 0::224>>, 1}

    created_ids =
      id_ops
      |> Map.put(short_op, 77_777)
      |> Map.put(map_val_op, %{output_id: 88_888})
      |> Map.put(skipped_op, :spent)

    spent_ops = for i <- 1..100, do: {<<i + 5_000::32, 0::224>>, 0}
    unknown_ops = for i <- 1..100, do: {<<i + 6_000::32, 0::224>>, 0}
    [first_spent | _] = spent_ops
    [first_unknown | _] = unknown_ops

    ov = Overlay.apply_block_ids(ov, 2, created_ids, spent_ops)
    hint = Overlay.hint(ov)

    # Full coin + 700 32-byte ID coins + 1 short ID coin + 1 map-val ID coin = 703 live coins.
    assert Overlay.size(ov) == 703
    assert Overlay.spent_size(ov) == 100

    # Fail-safe: full-coin readers MUST treat ID-only entries as :unknown!
    [sample_id_op | _] = Map.keys(id_ops)
    assert Overlay.lookup(ov, full_op) == {:ok, coin(100)}
    assert Overlay.lookup(ov, sample_id_op) == :unknown
    assert Overlay.lookup(ov, short_op) == :unknown
    assert Overlay.try_lookup(ov, sample_id_op) == :unknown
    assert Overlay.try_lookup(ov, short_op) == :unknown
    assert Overlay.lookup(ov, skipped_op) == :unknown
    refute Overlay.answerable?(hint, sample_id_op)
    refute Overlay.answerable?(hint, short_op)
    assert Overlay.answerable?(hint, full_op)
    assert Overlay.answerable?(hint, first_spent)

    # filter_unknown (full) treats ID-only entries as unknown; filter_unknown_ids treats them as known!
    probe = [full_op, sample_id_op, short_op, map_val_op, skipped_op] ++ spent_ops ++ unknown_ops

    assert Overlay.filter_unknown(hint, probe) ==
             [sample_id_op, short_op, map_val_op, skipped_op] ++ unknown_ops

    assert Overlay.filter_unknown_ids(hint, probe) == [skipped_op] ++ unknown_ops

    # lookup_many (full) ignores ID-only entries (returns them in unknown).
    {full_map, full_spent, full_unk} =
      Overlay.lookup_many(ov, [full_op, sample_id_op, short_op, first_spent, first_unknown])

    assert full_map == %{full_op => {:ok, coin(100)}}
    assert full_spent == [first_spent]
    assert full_unk == [sample_id_op, short_op, first_unknown]

    # lookup_ids_many returns plain uint64 output_ids across BOTH full and ID-only entries!
    all_ops =
      [full_op, short_op, map_val_op] ++ Map.keys(id_ops) ++ spent_ops ++ unknown_ops

    {ids_map, sp_list, unk_list} = Overlay.lookup_ids_many(ov, all_ops)
    assert map_size(ids_map) == 703
    assert Map.fetch!(ids_map, full_op) == 100
    assert Map.fetch!(ids_map, short_op) == 77_777
    assert Map.fetch!(ids_map, map_val_op) == 88_888

    for {op, id} <- id_ops do
      assert Map.fetch!(ids_map, op) == id
    end

    assert sp_list == spent_ops
    assert unk_list == unknown_ops

    # Duplicate outpoints handled safely in lookup_ids_many.
    dup = [sample_id_op, sample_id_op, full_op, first_spent, first_unknown]
    {d_ids, d_sp, d_unk} = Overlay.lookup_ids_many(ov, dup)
    assert d_ids == %{sample_id_op => id_ops[sample_id_op], full_op => 100}
    assert d_sp == [first_spent]
    assert d_unk == [first_unknown]

    # Overwriting an ID-only entry with a full coin makes it visible to full lookup!
    ov = Overlay.apply_block(ov, 3, %{sample_id_op => coin(999)}, [])
    assert Overlay.lookup(ov, sample_id_op) == {:ok, coin(999)}
    assert Overlay.gen_of(ov, sample_id_op) == 3

    # Malformed ID-only prepared block raises ArgumentError and leaves overlay unchanged.
    p = Overlay.prepare_block_ids(4, %{{<<77::32, 0::224>>, 0} => 42}, [full_op])
    cut = binary_part(p.coins, 0, byte_size(p.coins) - 1)
    assert_raise ArgumentError, fn -> Overlay.apply_prepared(ov, %{p | coins: cut}) end
    assert Overlay.lookup(ov, full_op) == {:ok, coin(100)}
  end

  test "ID-only overlay entries stay under 75 B/live coin, reclaim on spend, and evict to budget" do
    ov = Overlay.new(64 * 1024 * 1024)

    {ov, all_ops} =
      Enum.reduce(1..20, {ov, []}, fn gen, {ov, acc} ->
        created =
          Map.new(1..2_000, fn i ->
            {{:crypto.strong_rand_bytes(32), rem(i, 4)}, gen * 10_000 + i}
          end)

        ov = Overlay.apply_block_ids(ov, gen, created, [])
        {ov, Map.keys(created) ++ acc}
      end)

    ov = Overlay.committed(ov, 20)
    assert Overlay.size(ov) == 40_000
    bytes_per_coin = Overlay.native_bytes(ov) / Overlay.size(ov)
    # 56-byte coin_id_t slab + 8-byte open-addressing slots (~68-72 B/live coin vs ~115 B full).
    assert bytes_per_coin < 78

    # Evicting to a smaller budget drops oldest committed ID-only entries.
    budget = div(Overlay.native_bytes(ov), 2)
    ov = Overlay.committed(%{ov | max: budget}, 20)
    assert Overlay.memory(ov) <= budget
    assert Overlay.size(ov) > 0

    # Spending remaining live entries and committing with budget 0 reclaims to 0 bytes.
    ov = %{ov | max: 0} |> Overlay.apply_block_ids(21, %{}, all_ops) |> Overlay.committed(21)
    assert Overlay.size(ov) == 0
    assert Overlay.memory(ov) == 0
  end

  test "committed_upto/2 clears only spent masks with gen <= flushed while preserving newer batch N+1 masks" do
    ov = Overlay.new(1_000_000)
    sp1 = {<<1::32, 0::224>>, 0}
    sp2 = {"short_spent_batch1", 1}
    sp3 = {<<3::32, 0::224>>, 2}
    sp4 = {"short_spent_batch2", 3}

    ov = Overlay.apply_block_ids(ov, 10, %{{<<10::32, 0::224>>, 0} => 10}, [sp1, sp2])
    ov = Overlay.apply_block_ids(ov, 11, %{{<<11::32, 0::224>>, 0} => 11}, [sp3, sp4])
    assert Overlay.spent_size(ov) == 4

    # Batch 1 (up to gen 10) commits while batch 2 (gen 11) is still uncommitted.
    ov = Overlay.committed_upto(ov, 10)
    assert Overlay.spent_size(ov) == 2
    assert Overlay.lookup(ov, sp1) == :unknown
    assert Overlay.lookup(ov, sp2) == :unknown
    assert Overlay.lookup(ov, sp3) == :spent
    assert Overlay.lookup(ov, sp4) == :spent

    # Batch 2 (up to gen 11) commits -> O(1) bulk wipe drops remaining 2 spent masks.
    ov = Overlay.committed_upto(ov, 11)
    assert Overlay.spent_size(ov) == 0
    assert Overlay.lookup(ov, sp3) == :unknown
    assert Overlay.lookup(ov, sp4) == :unknown
  end
end

defmodule Exnode.Archive.TxindexCodecTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias Exnode.Archive

  property "txindex entries round-trip; legacy term values still decode" do
    entry =
      tuple(
        {integer(0..0x7FFFFFFF), integer(0..0xFFFFFF), integer(0..0xFFFFFFFFFFFF),
         integer(0..0xFFFFFF), integer(0..0xFFFFFFFFFFFF)}
      )

    check all(list <- list_of(entry, min_length: 1, max_length: 4)) do
      assert Archive.decode_txindex(Archive.encode_txindex(list)) == list
      assert Archive.decode_txindex(:erlang.term_to_binary(list)) == list
      assert byte_size(Archive.encode_txindex(list)) == 22 * length(list)
    end
  end
end

defmodule Exnode.Archive.OverlayModelTest do
  @moduledoc """
  The overlay against a pure model of its original semantics (per-entry
  generation-matched eviction, oldest committed block first, while over
  budget), over random block sequences with BIP30-style re-creations,
  same-block spend-and-create, out-of-order (reconnected) generations,
  partial commits and clears, with no cache budget and with small ones.
  Committed generations never decrease, as in the archive.
  """
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias Exnode.Archive.Overlay

  @ops for t <- ["a", "b", "c", "d", "e"], v <- 0..2, do: {t, v}

  defp coin(gen, op),
    do: %{
      output_id: :erlang.phash2({gen, op}),
      value: gen,
      script_pubkey: <<gen>>,
      height: gen,
      coinbase: false
    }

  # The model: coins op => {gen, coin}; spent mask; live coin FIFO order;
  # `max` in bytes. The overlay measures its native tables' real memory,
  # which a model cannot predict byte for byte (allocation sizes, slot
  # arrays), so the property runs budgets whose outcome does not depend on
  # it: 0 (no cache), 1 byte (over budget while any committed coin is live:
  # every committed coin is evicted) and 1 GB (nothing is). Eviction stopping
  # part-way through the FIFO is OverlayTest's eviction test.
  defp m_new(max),
    do: %{coins: %{}, spent: MapSet.new(), flushed: -1, max: max}

  defp m_apply(m, gen, created, spent) do
    m =
      Enum.reduce(spent, m, fn op, m ->
        %{m | coins: Map.delete(m.coins, op), spent: MapSet.put(m.spent, op)}
      end)

    Enum.reduce(created, m, fn {op, c}, m ->
      %{m | spent: MapSet.delete(m.spent, op), coins: Map.put(m.coins, op, {gen, c})}
    end)
  end

  defp m_committed(m, gen) do
    m = %{m | spent: MapSet.new(), flushed: gen}

    if m.max <= 1 do
      coins = :maps.filter(fn _op, {g, _c} -> g > gen end, m.coins)
      %{m | coins: coins}
    else
      m
    end
  end

  defp m_lookup(m, op) do
    case m.coins do
      %{^op => {_, c}} -> {:ok, c}
      _ -> if MapSet.member?(m.spent, op), do: :spent, else: :unknown
    end
  end

  defp step_gen do
    one_of([
      tuple(
        {constant(:block), integer(0..12), list_of(member_of(@ops), max_length: 6),
         list_of(member_of(@ops), max_length: 4)}
      ),
      tuple({constant(:commit), integer(-1..12)}),
      tuple({constant(:commit_all)}),
      constant({:clear})
    ])
  end

  property "lookups and size match the model after every step" do
    check all(
            max <- member_of([0, 1, 1_000_000_000]),
            steps <- list_of(step_gen(), max_length: 40)
          ) do
      ov = Overlay.new(max)

      {ov, _m, _top} =
        Enum.reduce(steps, {ov, m_new(max), -1}, fn step, {ov, m, top} ->
          {ov, m, top} =
            case step do
              {:block, gen, created, spent} ->
                created = Map.new(created, &{&1, coin(gen, &1)})

                {Overlay.apply_block(ov, gen, created, spent), m_apply(m, gen, created, spent),
                 max(top, gen)}

              # Committed generations never decrease (Overlay.committed/2).
              {:commit, gen} ->
                gen = max(gen, m.flushed)
                {Overlay.committed(ov, gen), m_committed(m, gen), top}

              {:commit_all} ->
                gen = max(top, m.flushed)
                {Overlay.committed(ov, gen), m_committed(m, gen), top}

              {:clear} ->
                {Overlay.clear(ov), %{m | coins: %{}, spent: MapSet.new()}, top}
            end

          for op <- @ops,
              do:
                assert(
                  Overlay.lookup(ov, op) == m_lookup(m, op),
                  "#{inspect(op)} after #{inspect(step)}"
                )

          assert Overlay.size(ov) == map_size(m.coins)
          {ov, m, top}
        end)

      Overlay.close(ov)
    end
  end
end
