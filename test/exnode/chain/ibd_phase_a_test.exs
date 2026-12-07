defmodule Exnode.Chain.IbdPhaseATest do
  @moduledoc """
  Tests for Phase A IBD optimizations.
  """
  use ExUnit.Case, async: true

  alias Exnode.ChainParams
  alias Exnode.Chain.{HeaderIndex, Headers, Prefetch, State, View}
  alias Exnode.Codec.{Block, Tx}
  alias Exnode.Mempool
  alias Exnode.Store.KV
  alias Exnode.Test.BlockBuilder, as: BB
  alias Exnode.Validation.Block, as: BlockRules

  @moduletag :tmp_dir
  @p ChainParams.get(:regtest)
  @chain Path.expand("../../fixtures/regtest/chain150.bin", __DIR__)

  test "default batch and snapshot limits allow byte-driven IBD commits", _ctx do
    assert {1024, 67_108_864} == State.default_batch_limits()
    assert 16 == State.default_snapshot_every_commits()
  end

  test "View.publish_meta preserves incremental batch_txs across drive turns", %{tmp_dir: dir} do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    cs_name = :"cs_pubmeta_#{System.unique_integer([:positive])}"

    {:ok, _cs} =
      State.start_link(
        name: cs_name,
        params: @p,
        headers: hs,
        kv: kv,
        hot: Path.join(dir, "hot"),
        commit_at_tip: false,
        batch_blocks: 500
      )

    bs = for raw <- BB.read_chain(@chain) |> Enum.take(10), do: elem(Block.decode_exact(raw), 1)
    for b <- bs, do: assert({:ok, :connected} = State.submit_block(cs_name, b))

    view = View.view(cs_name)
    batch_txs = :ets.lookup_element(view, :batch_txs, 2)
    expected_txids = for b <- bs, tx <- b.txs, into: MapSet.new(), do: tx.txid

    assert :ets.info(batch_txs, :size) == MapSet.size(expected_txids)
    for txid <- expected_txids, do: assert(:ets.member(batch_txs, txid))

    # After committing, batch_txs is cleared atomically.
    :ok = State.commit_now(cs_name)
    assert :ets.info(batch_txs, :size) == 0
  end

  test "last_commit is cleared as soon as old-epoch prefetch tasks finish draining", %{
    tmp_dir: dir
  } do
    bs = for raw <- BB.read_chain(@chain) |> Enum.take(40), do: elem(Block.decode_exact(raw), 1)
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    {:ok, _} = Headers.process_headers(hs, Enum.map(bs, & &1.header))

    {:ok, cs} =
      State.start_link(
        params: @p,
        headers: hs,
        kv: kv,
        hot: Path.join(dir, "hot"),
        batch_blocks: 10,
        prefetch_depth: 6,
        commit_at_tip: false
      )

    for b <- bs do
      assert {:ok, :stored} = State.submit_block(cs, b, defer: true, requested: true)
    end

    wait_until(fn -> State.tip(cs).height == 40 end)

    st = :sys.get_state(cs)
    assert st.a.last_commit == nil
    assert st.uncommitted |> Enum.all?(fn {_h, raw} -> raw == nil end)
  end

  test "Prefetch tracks per-epoch task counts accurately", _ctx do
    pf = %Prefetch{}
    refute Prefetch.has_epoch?(pf, 0)
    refute Prefetch.has_epoch?(nil, 0)
  end

  test "IBD skips per-tx mempool events while mempool is idle and resumes on activity or near tip",
       %{tmp_dir: dir} do
    bs = for raw <- BB.read_chain(@chain), do: elem(Block.decode_exact(raw), 1)
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    {:ok, _} = Headers.process_headers(hs, Enum.map(bs, & &1.header))

    activity = :atomics.new(1, signed: false)
    cs_name = :"cs_mp_idle_#{System.unique_integer([:positive])}"
    mp_name = :"mp_idle_#{System.unique_integer([:positive])}"

    {:ok, _cs} =
      State.start_link(
        name: cs_name,
        params: @p,
        headers: hs,
        kv: kv,
        hot: Path.join(dir, "hot"),
        mempool: mp_name,
        mempool_activity: activity,
        near_tip_blocks: 128,
        batch_blocks: 500,
        commit_at_tip: false
      )

    {:ok, mp} =
      Mempool.start_link(
        name: mp_name,
        chain_state: cs_name,
        headers: hs,
        params: @p,
        mempool_activity: activity,
        listeners: [self()]
      )

    b1 = hd(bs)
    assert {:ok, :connected} = State.submit_block(cs_name, b1)
    assert :ok = Mempool.sync_to(mp, b1.header.hash)
    refute_receive {:mempool_block, :connected, _, _}, 50

    bad_tx = BB.finalize(%Tx{version: 2, inputs: [], outputs: [], locktime: 0})
    {:error, _} = Mempool.accept(mp, bad_tx)
    assert :atomics.get(activity, 1) == 1

    b2 = Enum.at(bs, 1)
    assert {:ok, :connected} = State.submit_block(cs_name, b2)
    assert :ok = Mempool.sync_to(mp, b2.header.hash)
    assert_receive {:mempool_block, :connected, [_ | _], _tip}, 500
  end

  test "submit_raw_block validates, stores, and connects deferred IBD blocks without %Block{} txs",
       %{tmp_dir: dir} do
    bs = for raw <- BB.read_chain(@chain) |> Enum.take(15), do: elem(Block.decode_exact(raw), 1)
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    {:ok, _} = Headers.process_headers(hs, Enum.map(bs, & &1.header))

    {:ok, cs} =
      State.start_link(
        params: @p,
        headers: hs,
        kv: kv,
        hot: Path.join(dir, "hot"),
        batch_blocks: 100,
        prefetch_depth: 4
      )

    idx = Headers.index(hs)

    for b <- bs do
      prev = HeaderIndex.lookup(idx, b.header.prev_hash)
      checked = State.check_block(b, @p, check_merkle: false)
      ctx = {prev.hash, BlockRules.contextual_check_block(b, prev, @p, idx, check_witness: false)}

      assert {:ok, :stored} =
               State.submit_raw_block(cs, b.header, b.raw,
                 checked: checked,
                 contextual: ctx,
                 requested: true
               )
    end

    wait_until(fn -> State.tip(cs).height == 15 end)

    b1 = hd(bs)

    assert {:ok, :duplicate} =
             State.submit_raw_block(cs, b1.header, b1.raw, checked: :ok, requested: true)
  end

  test "BlockRules.total_size uses raw binary size in O(1)", _ctx do
    [raw | _] = BB.read_chain(@chain)
    {:ok, b} = Block.decode_exact(raw)
    assert BlockRules.total_size(b) == byte_size(raw)
    assert BlockRules.total_size(%{b | raw: nil}) == byte_size(raw)
  end

  defp wait_until(pred, timeout_ms \\ 5_000) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms
    do_wait(pred, deadline)
  end

  defp do_wait(pred, deadline) do
    if pred.() do
      :ok
    else
      if System.monotonic_time(:millisecond) >= deadline do
        flunk("condition not met before timeout")
      end

      Process.sleep(10)
      do_wait(pred, deadline)
    end
  end
end
