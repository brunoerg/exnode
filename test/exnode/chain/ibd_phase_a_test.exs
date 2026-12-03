defmodule Exnode.Chain.IbdPhaseATest do
  @moduledoc """
  Tests for Phase A IBD optimizations.
  """
  use ExUnit.Case, async: true

  alias Exnode.ChainParams
  alias Exnode.Chain.{Headers, State, View}
  alias Exnode.Codec.Block
  alias Exnode.Store.KV
  alias Exnode.Test.BlockBuilder, as: BB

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
end
