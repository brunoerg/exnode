defmodule Exnode.Archive.SpentBitsetTest do
  use ExUnit.Case, async: true

  alias Exnode.Archive
  alias Exnode.Archive.SpentBitset
  alias Exnode.ChainParams
  alias Exnode.Store.KV
  alias Exnode.Test.BlockBuilder, as: BB

  @moduletag :tmp_dir
  @p ChainParams.get(:regtest)
  @coin 100_000_000

  test "empty bitset allocates zero chunk bytes and grows lazily across chunk boundaries" do
    bs = SpentBitset.new()
    assert SpentBitset.bytes(bs) == 0
    assert SpentBitset.filter_spent(bs, [0, 1, 524_288, 1_000_000]) == {:ok, []}

    ids = [0, 63, 64, 524_287, 524_288, 2_000_000]
    assert :ok = SpentBitset.set_many(bs, ids)
    assert SpentBitset.bytes(bs) > 0

    {:ok, found} = SpentBitset.filter_spent(bs, ids ++ [1, 65, 524_289, 3_000_000])
    assert Enum.sort(found) == Enum.sort(ids)

    assert :ok = SpentBitset.clear_many(bs, [63, 524_288])
    {:ok, after_clear} = SpentBitset.filter_spent(bs, ids)
    assert Enum.sort(after_clear) == [0, 64, 524_287, 2_000_000]
  end

  test "out-of-range output ids return :out_of_range on set and :fallback on filter" do
    bs = SpentBitset.new()
    huge = 10_000_000_000
    assert SpentBitset.set_many(bs, [1, huge]) == :out_of_range
    # Validation runs before mutation, so bit 1 was not set.
    assert SpentBitset.filter_spent(bs, [1]) == {:ok, []}
    assert SpentBitset.filter_spent(bs, [1, huge]) == :fallback
  end

  test "concurrent lock-free readers stay consistent while writer sets and clears bits" do
    bs = SpentBitset.new()
    parent = self()

    readers =
      for r <- 1..8 do
        spawn_link(fn ->
          ids = for i <- 0..1_000, do: i * 100 + r

          total =
            Enum.reduce(1..50, 0, fn _, acc ->
              {:ok, spent} = SpentBitset.filter_spent(bs, ids)
              acc + length(spent)
            end)

          send(parent, {:reader, total})
        end)
      end

    for batch <- 0..40 do
      ids = for i <- 1..200, do: batch * 2_000 + i
      assert :ok = SpentBitset.set_many(bs, ids)
      if rem(batch, 5) == 0, do: assert(:ok = SpentBitset.clear_many(bs, Enum.take(ids, 50)))
    end

    for _ <- readers, do: assert_receive({:reader, n} when is_integer(n), 10_000)
  end

  test "Archive spent_many matches KV :spends across connect, commit, disconnect, reconnect, and reopen",
       %{tmp_dir: dir} do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    a_dir = Path.join(dir, "a")
    a = Archive.open(kv, a_dir, nil, @p.genesis)
    assert a.spent_bitset != nil

    cb = fn h, tag ->
      BB.coinbase_with(h, 50 * @coin, outputs: [{50 * @coin, <<0x51>>}, {0, <<0x6A, tag>>}])
    end

    no_delta = %{created: %{}, spent: []}
    dummy_tx = fn tag -> BB.tx([{<<tag::256>>, 0}], [{@coin, <<0x51>>}]) end
    b1 = BB.build(@p.genesis.header, [cb.(1, 1), dummy_tx.(1)])
    b2 = BB.build(b1.header, [cb.(2, 2), dummy_tx.(2)])
    b3 = BB.build(b2.header, [cb.(3, 3), dummy_tx.(3)])

    # Uncommitted spends are NOT in spent_bitset until flush.
    a = Archive.connect(a, b1, 1, [1], delta: no_delta, commit: false)
    assert Archive.spent_many(a, [1, 2, 3]) == MapSet.new()
    assert Archive.spent_many(Archive.reader(a), [1, 2, 3]) == MapSet.new()

    a = Archive.flush(a)
    assert Archive.spent_many(a, [1, 2, 3]) == MapSet.new([1])
    assert Archive.spent_many(Archive.reader(a), [1, 2, 3]) == MapSet.new([1])

    # Commit b2 spending output 2, then disconnect b2: bit 2 must be cleared.
    a = a |> Archive.connect(b2, 2, [2], delta: no_delta, commit: false) |> Archive.flush()
    assert Archive.spent_many(a, [1, 2, 3]) == MapSet.new([1, 2])

    {a, _id2} = Archive.disconnect_tip(a)
    assert Archive.spent_many(a, [1, 2, 3]) == MapSet.new([1])
    assert Archive.spent_many(Archive.reader(a), [1, 2, 3]) == MapSet.new([1])

    # Reconnect b2 (uncommitted) -> still unspent in committed bitset; after flush -> spent.
    a = Archive.connect(a, b2, 2, [2], delta: no_delta, commit: false)
    assert Archive.spent_many(Archive.reader(a), [1, 2, 3]) == MapSet.new([1])
    a = a |> Archive.connect(b3, 3, [3], delta: no_delta, commit: false) |> Archive.flush()
    assert Archive.spent_many(a, [1, 2, 3]) == MapSet.new([1, 2, 3])

    Archive.close(a)

    # Reopened archive disables bitset (nil) and reads KV :spends directly with identical answers.
    a2 = Archive.open(kv, a_dir, nil, @p.genesis)
    assert a2.spent_bitset == nil
    assert Archive.spent_many(a2, [1, 2, 3, 4]) == MapSet.new([1, 2, 3])

    Archive.close(a2)
    KV.close(kv)
  end
end
