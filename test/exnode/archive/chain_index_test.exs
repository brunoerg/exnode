defmodule Exnode.Archive.ChainIndexTest do
  @moduledoc """
  Tests for the compact `:meta` `"ci" <> <<id::32>>` chain index used by
  `Archive.rebuild_chain/2`:

  * Linear fast path (direct streaming into ETS with zero intermediate map)
  * Non-linear reorged store (`disconnect_tip` + competing fork where `id != height`)
  * Full legacy fallback (pre-upgrade store with zero `"ci"` keys)
  * Partial legacy fallback (early blocks missing `"ci"`, newer blocks have `"ci"`)
  """
  use ExUnit.Case, async: true

  alias Exnode.{Archive, ChainParams}
  alias Exnode.Store.KV
  alias Exnode.Test.BlockBuilder, as: BB

  @moduletag :tmp_dir

  defp snapshot_chain(a) do
    tip = Archive.tip(a)

    %{
      tip: tip,
      ids: for(h <- 0..tip.height, do: {h, Archive.id_at(a, h)}),
      tx_counts: for(h <- 0..tip.height, do: {h, Archive.chain_tx_count(a, h)})
    }
  end

  defp reopen_snapshot(kv, hot, genesis) do
    a = Archive.open(kv, hot, nil, genesis)
    snap = snapshot_chain(a)
    Archive.close(a)
    snap
  end

  test "linear fast path, legacy fallback, and partial legacy fallback match identically",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {:ok, kv} = KV.open(Path.join(dir, "index"), mode: :canonical)
    hot = Path.join(dir, "archive")

    a = Archive.open(kv, hot, nil, p.genesis)

    {a, _prev} =
      Enum.reduce(1..12, {a, p.genesis.header}, fn h, {a, prev} ->
        b = BB.build(prev, [BB.coinbase(h, 5_000_000_000)])
        {Archive.connect(a, b, h, [], commit: true), b.header}
      end)

    expected = snapshot_chain(a)
    Archive.close(a)

    # 1. Linear fast path (all "ci" rows 0..12 present)
    assert reopen_snapshot(kv, hot, p.genesis) == expected

    # 2. Partial legacy fallback (early "ci" rows 0..5 deleted, 6..12 present)
    del_early = for id <- 0..5, do: {:delete, :meta, "ci" <> <<id::32>>}
    :ok = KV.write(kv, del_early, sync: true)
    assert reopen_snapshot(kv, hot, p.genesis) == expected

    # 3. Full legacy fallback (all "ci" rows deleted)
    del_rest = for id <- 6..12, do: {:delete, :meta, "ci" <> <<id::32>>}
    :ok = KV.write(kv, del_rest, sync: true)
    assert reopen_snapshot(kv, hot, p.genesis) == expected

    KV.close(kv)
  end

  test "non-linear reorged store (id != height) rebuilds exact active chain via ci map",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {:ok, kv} = KV.open(Path.join(dir, "index"), mode: :canonical)
    hot = Path.join(dir, "archive")

    a = Archive.open(kv, hot, nil, p.genesis)
    b1 = BB.build(p.genesis.header, [BB.coinbase(1, 5_000_000_000)])
    b2a = BB.build(b1.header, [BB.coinbase(2, 5_000_000_000)])
    b3a = BB.build(b2a.header, [BB.coinbase(3, 5_000_000_000)])

    a =
      a
      |> Archive.connect(b1, 1, [], commit: true)
      |> Archive.connect(b2a, 2, [], commit: true)
      |> Archive.connect(b3a, 3, [], commit: true)

    # Disconnect b3a and b2a, then connect a competing 3-block fork (id 4, 5, 6 at heights 2, 3, 4)
    {a, _} = Archive.disconnect_tip(a)
    {a, _} = Archive.disconnect_tip(a)

    b2b = BB.build(b1.header, [BB.coinbase_with(2, 5_000_000_000, script_sig: <<2, 99>>)])
    b3b = BB.build(b2b.header, [BB.coinbase(3, 5_000_000_000)])
    b4b = BB.build(b3b.header, [BB.coinbase(4, 5_000_000_000)])

    a =
      a
      |> Archive.connect(b2b, 2, [], commit: true)
      |> Archive.connect(b3b, 3, [], commit: true)
      |> Archive.connect(b4b, 4, [], commit: true)

    expected = snapshot_chain(a)
    # Confirm non-linear: tip height is 4, tip id is 6 (orphaned ids 2 and 3 exist in :blocks)
    assert expected.tip.height == 4
    assert expected.tip.id == 6
    Archive.close(a)

    # Fast ci map walk must match exactly (excluding orphaned ids 2 and 3)
    assert reopen_snapshot(kv, hot, p.genesis) == expected

    # And legacy fallback must also match identically
    del_all = KV.fold_keys(kv, :meta, "ci", [], fn k, acc -> [{:delete, :meta, k} | acc] end)
    :ok = KV.write(kv, del_all, sync: true)
    assert reopen_snapshot(kv, hot, p.genesis) == expected

    KV.close(kv)
  end
end
