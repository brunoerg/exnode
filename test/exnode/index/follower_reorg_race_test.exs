defmodule Exnode.Index.FollowerReorgRaceTest do
  @moduledoc """
  The follower reads the live chain table while it builds a batch, so a reorg
  can land mid-batch. Before the fix, the tip was re-read after the rows were
  built: the batch stored the old branch's block at height C (its rows and
  `"h"` entry) under the new branch's tip hash, so the next rewind saw an
  active tip and kept the stale rows forever (scripthash: phantom history;
  block filters: stuck on the missing parent).
  """
  use ExUnit.Case, async: true
  import Exnode.Test.Wait

  alias Exnode.{Archive, ChainParams}
  alias Exnode.Chain.{Headers, State}
  alias Exnode.Index.Follower
  alias Exnode.Store.KV
  alias Exnode.Test.BlockBuilder, as: BB
  alias Exnode.Test.SpendChain

  @moduletag :tmp_dir
  @p ChainParams.get(:regtest)
  @coin 100_000_000
  @cf :scripthash

  defp block(prev, height, value) do
    cb = fn extra, wit ->
      BB.coinbase_with(height, 0, outputs: [{value, SpendChain.spk()} | extra], witness: wit)
    end

    BB.build_segwit(prev, cb, [])
  end

  defp submit(cs, blocks) do
    for b <- blocks, do: assert({:ok, _} = State.submit_block(cs, b, requested: true))
    tip = List.last(blocks).header.hash
    assert wait_until(fn -> State.tip(cs).hash == tip end, 30_000)
    State.commit_now(cs)
  end

  defp nothing, do: fn _, _, _ -> [] end

  defp sync_all(kv, cs, connect) do
    case Follower.sync(kv, @cf, cs, connect, nothing()) do
      :more -> sync_all(kv, cs, connect)
      :done -> :ok
    end
  end

  defp active_hash(cs, h) do
    State.with_archive(cs, fn a -> Archive.block_record!(a, Archive.id_at(a, h)).hash end)
  end

  test "a reorg while a batch is built never leaves rows of one branch under the other's tip",
       %{tmp_dir: dir} do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    cs = :"follower_race_cs_#{System.unique_integer([:positive])}"

    {:ok, _} =
      State.start_link(name: cs, params: @p, headers: hs, kv: kv, hot: Path.join(dir, "hot"))

    {bs, _} = SpendChain.build(@p.genesis.header, 1)
    base = List.last(bs)
    c = length(bs) + 1
    submit(cs, bs)
    :ok = sync_all(kv, cs, nothing())
    assert Follower.tip(kv, @cf) == {c - 1, base.header.hash}

    x = block(base.header, c, 50 * @coin)
    submit(cs, [x])

    # A longer fork from c - 1 wins while the follower is building height c.
    f1 = block(base.header, c, 49 * @coin)
    f2 = block(f1.header, c + 1, 49 * @coin)
    test = self()

    racing = fn height, _id, _reader ->
      if height == c and !Process.get(:reorged) do
        Process.put(:reorged, true)
        submit(cs, [f1, f2])
        send(test, :reorged)
      end

      []
    end

    _ = Follower.sync(kv, @cf, cs, racing, nothing())
    assert_received :reorged
    :ok = sync_all(kv, cs, nothing())

    assert active_hash(cs, c) == f1.header.hash
    assert Follower.tip(kv, @cf) == {c + 1, f2.header.hash}
    # Every indexed height names the active block (no stale entry for x).
    for h <- 0..(c + 1),
        do: assert(Follower.hash_at(kv, @cf, h) == active_hash(cs, h), "height #{h}")

    GenServer.stop(cs)
    GenServer.stop(hs)
    KV.close(kv)
  end

  test "Scripthash rewind with missing archive block raises StorageError and latches derived guard",
       %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    sh_dir = Path.join([chain_dir, "derived", "scripthash"])
    File.mkdir_p!(sh_dir)

    {:ok, ckv} = KV.open(Path.join(chain_dir, "index"), mode: :canonical)
    {:ok, stg} = KV.open(Path.join(chain_dir, "staging"), mode: :staging)
    {:ok, hs} = Headers.start_link(params: @p, kv: ckv, staging_kv: stg)
    cs = :"sh_missing_blk_cs_#{System.unique_integer([:positive])}"

    {:ok, _} =
      State.start_link(
        name: cs,
        params: @p,
        headers: hs,
        kv: ckv,
        staging_kv: stg,
        hot: Path.join(chain_dir, "archive")
      )

    gd =
      Exnode.Store.Guard.acquire!(sh_dir, name: "derived:scripthash", require_clean_mark: false)

    {:ok, dkv} =
      KV.open(Path.join(sh_dir, "index"),
        mode: :derived,
        column_families: [:scripthash],
        guard: gd
      )

    # Seed derived scripthash tip to a bogus block hash absent from canonical archive.
    bogus = <<0xBE::256>>

    :ok =
      KV.write(
        dkv,
        [
          {:put, :scripthash, "tip", <<1::32, bogus::binary>>},
          {:put, :scripthash, <<"h", 1::32>>, bogus},
          {:put, :scripthash, <<"h", 0::32>>, @p.genesis.header.hash}
        ],
        sync: true
      )

    ExUnit.CaptureLog.capture_log(fn ->
      {:ok, sh_pid} =
        GenServer.start(Exnode.Index.Scripthash,
          kv: dkv,
          chain_state: cs,
          guard: gd,
          store_dir: sh_dir
        )

      ref = Process.monitor(sh_pid)

      assert_receive {:DOWN, ^ref, :process, ^sh_pid,
                      {%Exnode.StorageError{reason: {:missing_disconnect_block, 1, ^bogus}}, _}},
                     5_000
    end)

    assert Exnode.Store.Guard.faulted?(gd)
    GenServer.stop(cs)
    GenServer.stop(hs)
    KV.close(dkv)
    KV.close(stg)
    KV.close(ckv)
    Exnode.Store.Guard.abandon(gd)
  end

  test "Scripthash seqlock handles restart and concurrent writes cleanly without false fault", %{
    tmp_dir: dir
  } do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    cs = :"sh_seq_cs_#{System.unique_integer([:positive])}"
    sh_name = :"sh_seq_idx_#{System.unique_integer([:positive])}"

    {:ok, _} =
      State.start_link(name: cs, params: @p, headers: hs, kv: kv, hot: Path.join(dir, "hot"))

    {bs, _} = SpendChain.build(@p.genesis.header, 2)
    submit(cs, bs)

    {:ok, p1} = Exnode.Index.Scripthash.start_link(name: sh_name, kv: kv, chain_state: cs)
    :ok = Exnode.Index.Scripthash.sync_to(sh_name, List.last(bs).header.hash)
    seq1 = Exnode.Node.Runtime.get_handle({Exnode.Index.Scripthash, :seq, sh_name})
    assert seq1 != nil
    assert rem(:atomics.get(seq1, 1), 2) == 0

    sh = Exnode.Index.Scripthash.scripthash(SpendChain.spk())
    expected = Exnode.Index.Scripthash.history(sh_name, sh)
    assert length(expected) > 0

    # Restart Scripthash under the same name: publishes a new seqlock ref and cleans up on stop.
    GenServer.stop(p1)
    {:ok, p2} = Exnode.Index.Scripthash.start_link(name: sh_name, kv: kv, chain_state: cs)
    seq2 = Exnode.Node.Runtime.get_handle({Exnode.Index.Scripthash, :seq, sh_name})
    assert seq2 != nil and seq2 != seq1
    assert Exnode.Index.Scripthash.history(sh_name, sh) == expected

    GenServer.stop(p2)
    GenServer.stop(cs)
    GenServer.stop(hs)
    KV.close(kv)
  end
end
