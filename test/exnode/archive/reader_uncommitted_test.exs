defmodule Exnode.Archive.ReaderUncommittedTest do
  @moduledoc """
  Regression: the reader shares the archive's live chain tables, which
  `connect(commit: false)` fills before anything is committed. After a
  reorg, a reader resolved a height to an uncommitted block (whose record
  is not in the KV, so `block_record!/2` raised) and saw a reconnected
  block as on chain before its spend records were committed (an output it
  spends read as unspent while the block read as on chain).

  Storage fixtures (arbitrary spent output ids), not consensus-valid blocks.
  """
  use ExUnit.Case, async: true

  alias Exnode.{Archive, ChainParams}
  alias Exnode.Store.KV
  alias Exnode.Test.BlockBuilder, as: BB

  @moduletag :tmp_dir
  @p ChainParams.get(:regtest)
  @coin 100_000_000
  @op_true <<0x51>>
  @no_delta %{created: %{}, spent: []}

  defp cb(h, tag),
    do: BB.coinbase_with(h, 50 * @coin, outputs: [{50 * @coin, @op_true}, {0, <<0x6A, tag>>}])

  defp connect(a, block, h, spent),
    do: Archive.connect(a, block, h, spent, delta: @no_delta, commit: false)

  test "a reader sees only committed blocks across a reorg", %{tmp_dir: dir} do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    a = Archive.open(kv, Path.join(dir, "a"), nil, @p.genesis)

    t = BB.tx([{:binary.copy(<<7>>, 32), 0}], [{@coin, @op_true}, {@coin, @op_true}])
    b1 = BB.build(@p.genesis.header, [cb(1, 1), t])
    a = a |> connect(b1, 1, [1]) |> Archive.flush()

    {:ok, %{output_id: out}} =
      Map.fetch!(Archive.committed_answers(a, [{t.txid, 1}]), {t.txid, 1})

    u = BB.tx([{t.txid, 1}], [{@coin, @op_true}])
    b2 = BB.build(b1.header, [cb(2, 2), u])
    a = a |> connect(b2, 2, [out]) |> Archive.flush()
    id2 = Archive.id_at(a, 2)
    r = Archive.reader(a)
    assert Archive.spent_on_chain?(r, out)

    # Reorg back onto b2, not yet committed: the reader keeps the committed
    # chain (b2 off it, t:1 unspent), consistently.
    {a, ^id2} = Archive.disconnect_tip(a)
    a = connect(a, b2, 2, [out])
    assert Archive.on_chain?(a, id2)

    for r <- [r, Archive.reader(a)] do
      assert Archive.id_at(r, 2) == nil
      refute Archive.on_chain?(r, id2)
      refute Archive.spent_on_chain?(r, out)
    end

    a = Archive.flush(a)
    assert Archive.id_at(r, 2) == id2
    assert Archive.on_chain?(r, id2)
    assert Archive.spent_on_chain?(r, out)

    # Reorg onto a new block, not yet committed: its record is only in the batch.
    b2x = BB.build(b1.header, [cb(2, 3)])
    {a, ^id2} = Archive.disconnect_tip(a)
    a = connect(a, b2x, 2, [])
    idx = Archive.id_at(a, 2)
    assert idx != id2
    assert Archive.chain_tx_count(a, 2) == 4

    for r <- [r, Archive.reader(a)] do
      assert Archive.id_at(r, 2) == nil
      assert Archive.chain_tx_count(r, 2) == nil
      refute Archive.on_chain?(r, idx)
      assert Archive.id_at(r, 1) == Archive.id_at(a, 1)
    end

    a = Archive.flush(a)
    assert Archive.id_at(r, 2) == idx
    assert Archive.block_record!(r, idx).hash == b2x.header.hash

    Archive.close(a)
    KV.close(kv)
  end

  test "reopened archive initializes committed_next so reader ignores uncommitted connects", %{
    tmp_dir: dir
  } do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    a = Archive.open(kv, Path.join(dir, "a"), nil, @p.genesis)
    b1 = BB.build(@p.genesis.header, [cb(1, 1)])
    a = a |> connect(b1, 1, []) |> Archive.flush()
    Archive.close(a)

    # Reopen archive: committed_next must match persisted next, not nil!
    a2 = Archive.open(kv, Path.join(dir, "a"), nil, @p.genesis)
    assert a2.committed_next == a2.next

    b2 = BB.build(b1.header, [cb(2, 2)])
    a2 = connect(a2, b2, 2, [])
    r = Archive.reader(a2)
    assert r.next == a2.committed_next
    assert Archive.id_at(r, 2) == nil
    assert Archive.id_at(r, 1) == Archive.id_at(a2, 1)

    # Disconnecting an uncommitted tip must keep intact height 1 row in ETS.
    {a2, _} = Archive.disconnect_tip(a2)
    assert Archive.id_at(r, 1) != nil

    Archive.close(a2)
    KV.close(kv)
  end

  test "corrupt txindex, blockhash, and spends rows raise StorageError and latch guard", %{
    tmp_dir: dir
  } do
    # 1. Corrupt :txindex row length
    dir1 = Path.join(dir, "c1")
    g1 = Exnode.Store.Guard.acquire!(dir1, name: "canonical", require_clean_mark: false)
    {:ok, kv1} = KV.open(Path.join(dir1, "kv"), guard: g1)
    a1 = Archive.open(kv1, Path.join(dir1, "a"), nil, @p.genesis)
    b1 = BB.build(@p.genesis.header, [cb(1, 1)])
    a1 = a1 |> connect(b1, 1, []) |> Archive.flush()
    bad_txid = <<9::256>>
    :ok = KV.write(kv1, [{:put, :txindex, bad_txid, <<1, 2, 3>>}])

    ExUnit.CaptureLog.capture_log(fn ->
      assert_raise Exnode.StorageError, ~r/corrupt txindex/, fn ->
        Archive.tx_location(Archive.reader(a1), bad_txid)
      end
    end)

    assert Exnode.Store.Guard.faulted?(g1)
    Archive.close(a1)
    KV.close(kv1)
    Exnode.Store.Guard.abandon(g1)

    # 2. Corrupt :blockhash value length
    dir2 = Path.join(dir, "c2")
    g2 = Exnode.Store.Guard.acquire!(dir2, name: "canonical", require_clean_mark: false)
    {:ok, kv2} = KV.open(Path.join(dir2, "kv"), guard: g2)
    a2 = Archive.open(kv2, Path.join(dir2, "a"), nil, @p.genesis)
    bad_bh = <<8::256>>
    :ok = KV.write(kv2, [{:put, :blockhash, bad_bh, <<1, 2>>}])

    ExUnit.CaptureLog.capture_log(fn ->
      assert_raise Exnode.StorageError, ~r/corrupt blockhash/, fn ->
        Archive.block_id(Archive.reader(a2), bad_bh)
      end
    end)

    assert Exnode.Store.Guard.faulted?(g2)
    Archive.close(a2)
    KV.close(kv2)
    Exnode.Store.Guard.abandon(g2)

    # 3. Corrupt :spends row length
    dir3 = Path.join(dir, "c3")
    g3 = Exnode.Store.Guard.acquire!(dir3, name: "canonical", require_clean_mark: false)
    {:ok, kv3} = KV.open(Path.join(dir3, "kv"), guard: g3)
    a3 = Archive.open(kv3, Path.join(dir3, "a"), nil, @p.genesis)
    a3 = a3 |> connect(b1, 1, []) |> Archive.flush()
    :ok = KV.write(kv3, [{:put, :spends, <<1::64>>, <<1, 2, 3>>}])

    ExUnit.CaptureLog.capture_log(fn ->
      assert_raise Exnode.StorageError, ~r/corrupt spend/, fn ->
        Archive.spent_on_chain?(Archive.reader(a3), 1)
      end
    end)

    assert Exnode.Store.Guard.faulted?(g3)
    Archive.close(a3)
    KV.close(kv3)
    Exnode.Store.Guard.abandon(g3)
  end

  test "reopening a pruned archive with defer_prune: true cleans up pending witness segments on finalize",
       %{tmp_dir: dir} do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    a_dir = Path.join(dir, "a")

    a =
      Archive.open(kv, a_dir, nil, @p.genesis,
        defer_prune: true,
        prune_keep: 2,
        max: 200
      )

    # Connect enough witness-bearing blocks to roll and mark witness segment 0 pruned
    # without calling finalize_pruned_witness before closing (simulating restart).
    {a, _} =
      Enum.reduce(1..12, {a, @p.genesis.header}, fn h, {a, prev} ->
        wtx =
          BB.tx(
            [{<<h::256>>, 0, witness: [:binary.copy(<<1>>, 80)]}],
            [{@coin, @op_true}]
          )

        b = BB.build(prev, [cb(h, h), wtx])
        {Archive.connect(a, b, h, [1], delta: @no_delta, commit: false), b.header}
      end)

    a = Archive.flush(a)
    assert a.wpruned >= 0
    seg0 = Path.join([a_dir, "witness", "00000.seg"])
    assert File.exists?(seg0)
    Archive.close(a)

    # Reopen with defer_prune: true: wpruned_deleted must start at -1 so finalize removes seg0.
    a2 =
      Archive.open(kv, a_dir, nil, @p.genesis,
        defer_prune: true,
        prune_keep: 2,
        max: 200
      )

    assert a2.wpruned >= 0
    assert a2.wpruned_deleted == -1
    a2 = Archive.finalize_pruned_witness(a2, a2.wpruned)
    assert a2.wpruned_deleted == a2.wpruned
    refute File.exists?(seg0)

    Archive.close(a2)
    KV.close(kv)
  end
end
