defmodule Exnode.Mempool.DumpTest do
  @moduledoc "The file format of mempool.dat. That Core reads it too: functional/mempool_persist_test."
  use ExUnit.Case, async: true

  alias Exnode.Mempool.Dump
  alias Exnode.Test.Coins

  @moduletag :tmp_dir

  setup %{tmp_dir: dir}, do: %{path: Path.join(dir, "mempool.dat")}

  defp txs(n) do
    for i <- 1..n, do: {Coins.spend([{<<i::256>>, i, 10_000 + i}], 1_000), 1_700_000_000 + i}
  end

  # The batches as they came, and the unbroadcast txids.
  defp read(path, size \\ 64) do
    case Dump.read(path, size, [], &[&1 | &2]) do
      {:ok, batches, unbroadcast} -> {:ok, Enum.reverse(batches), unbroadcast}
      {:error, reason, batches} -> {:error, reason, Enum.reverse(batches)}
      other -> other
    end
  end

  test "gives back what was written, in order and in batches", %{path: path} do
    txs = txs(10)
    unbroadcast = for {tx, _} <- Enum.take(txs, 3), do: tx.txid
    assert {:ok, bytes} = Dump.write(path, txs, unbroadcast)
    assert File.stat!(path).size == bytes
    refute File.exists?(path <> ".new")

    assert {:ok, batches, read} = read(path, 4)
    assert Enum.map(batches, &length/1) == [4, 4, 2]
    assert Enum.concat(batches) == txs
    assert Enum.sort(read) == Enum.sort(unbroadcast)

    assert {:ok, _} = Dump.write(path, [], [])
    assert read(path) == {:ok, [], []}
  end

  test "a file of many pieces, with txs across their borders", %{path: path} do
    txs =
      for i <- 1..60 do
        script = <<0x6A>> <> :binary.copy(<<i>>, 70_001 + i)
        {Coins.tx([{<<i::256>>, 0, 10_000}], [{9_000, script}]), i}
      end

    assert {:ok, bytes} = Dump.write(path, txs, [])
    assert bytes > 4_000_000
    assert {:ok, batches, []} = read(path)
    assert Enum.concat(batches) == txs
    # A tx does not keep the piece it was read with in memory.
    [{tx, _} | _] = hd(batches)
    assert :binary.referenced_byte_size(tx.raw) == byte_size(tx.raw)
  end

  test "reads version 1, and passes over fee deltas", %{path: path} do
    [{tx, time}] = txs(1)

    File.write!(path, [
      <<1::little-64, 1::little-64>>,
      tx.raw,
      <<time::little-64, 500::little-64>>,
      <<2, 7::256, 1::64, 8::256, 2::64>>,
      <<1, 9::256>>
    ])

    assert read(path) == {:ok, [[{tx, time}]], [<<9::256>>]}
  end

  test "a file cut off anywhere gives what is whole", %{path: path} do
    txs = txs(3)
    {:ok, bytes} = Dump.write(path, txs, [<<1::256>>])
    whole = File.read!(path)

    counts =
      for size <- 0..(bytes - 1) do
        File.write!(path, binary_part(whole, 0, size))
        assert {:error, :truncated, batches} = read(path)
        read = Enum.concat(batches)
        assert read == Enum.take(txs, length(read))
        length(read)
      end

    assert counts == Enum.sort(counts)
    assert List.last(counts) == 3
  end

  test "files that are none", %{path: path} do
    assert read(path) == :missing
    File.write!(path, <<3::little-64, 0::64>>)
    assert read(path) == {:error, :unknown_version, []}
    File.write!(path, <<2::little-64, 7, 0::64>>)
    assert read(path) == {:error, :bad_key, []}
    # A count of txs that is not true.
    File.write!(path, <<1::little-64, -1::64, 0::800>>)
    assert {:error, :truncated, _} = read(path)

    :rand.seed(:exsss, {1, 2, 3})

    for _ <- 1..200 do
      File.write!(path, [<<1::little-64, 5::little-64>>, :rand.bytes(300)])
      assert {:error, _, _} = read(path)
    end
  end

  test "writes at the same time follow one another", %{path: path} do
    txs = txs(300)
    write = fn n -> Dump.write(path, Enum.take(txs, n), []) end
    results = 1..12 |> Enum.map(&Task.async(fn -> write.(&1 * 25) end)) |> Task.await_many(60_000)
    assert Enum.all?(results, &match?({:ok, _}, &1))
    assert {:ok, batches, []} = read(path)
    read = Enum.concat(batches)
    assert rem(length(read), 25) == 0 and read == Enum.take(txs, length(read))
  end

  test "a failed write leaves the old file", %{path: path} do
    {:ok, _} = Dump.write(path, txs(2), [])
    old = File.read!(path)

    File.mkdir!(path <> ".new")
    assert {:error, :eisdir} = Dump.write(path, txs(3), [])
    assert File.read!(path) == old
    File.rmdir!(path <> ".new")

    # It fails in the middle, too.
    assert {:error, _} = Dump.write(path, txs(2) ++ [{%{raw: :none}, 1}], [])
    assert File.read!(path) == old
    refute File.exists?(path <> ".new")
  end
end
