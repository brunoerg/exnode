defmodule Exnode.Chain.PendingStoreTest do
  use Exnode.NodeCase

  alias Exnode.Chain.{Headers, State}
  alias Exnode.ChainParams
  alias Exnode.Node.Runtime
  alias Exnode.Store.KV
  alias Exnode.Test.BlockBuilder, as: BB
  alias Exnode.Test.SpendChain

  @coin 100_000_000

  test "normal IBD in split-store mode keeps pending blocks in ETS with zero staging :pending writes",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, _} = SpendChain.build(p.genesis.header, 40)
    ms_block = Enum.at(blocks, 34)

    %{name: name, n: n} =
      TestNode.start(dir,
        assume_valid: "0",
        sync_mode: :milestone,
        milestone: %{height: 35, hash: ms_block.header.hash}
      )

    staging_kv = Runtime.staging_kv(name)

    {:ok, _} =
      Headers.process_headers(n.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    # Submit out-of-order (reverse) so blocks genuinely sit in pending before connecting!
    for b <- Enum.reverse(blocks) do
      {:ok, _} = State.submit_block(n.chain_state, b, defer: true, requested: true)
    end

    # Nothing should have been written to staging RocksDB :pending (all fit in 512 MiB ETS)!
    assert KV.fold_keys(staging_kv, :pending, <<>>, 0, fn _, c -> c + 1 end) == 0

    last_h = List.last(blocks).header.hash
    wait_until(fn -> State.tip(n.chain_state).hash == last_h end, 10_000)
    :ok = State.commit_now(n.chain_state)

    assert KV.fold_keys(staging_kv, :pending, <<>>, 0, fn _, c -> c + 1 end) == 0
    :ok = stop_supervised!(name)
  end

  test "overflow past pending_memory_bytes spills to staging :pending and cleans up on commit",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, _} = SpendChain.build(p.genesis.header, 12)
    [b1 | rest] = blocks

    # Tiny 500-byte ETS budget forces most held blocks to spill to staging :pending.
    %{name: name, n: n} =
      TestNode.start(dir,
        assume_valid: "0",
        pending_memory_bytes: 500
      )

    staging_kv = Runtime.staging_kv(name)

    {:ok, _} =
      Headers.process_headers(n.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    # Submit blocks 2..12 first while block 1 is missing.
    for b <- rest do
      {:ok, :stored} = State.submit_block(n.chain_state, b, defer: true, requested: true)
    end

    spilled = KV.fold_keys(staging_kv, :pending, <<>>, 0, fn _, c -> c + 1 end)
    assert spilled > 0

    # Now supply block 1: all 12 blocks connect and staging :pending is cleaned up.
    assert {:ok, :connected} = State.submit_block(n.chain_state, b1, requested: true)
    last_h = List.last(blocks).header.hash
    wait_until(fn -> State.tip(n.chain_state).hash == last_h end, 10_000)
    :ok = State.commit_now(n.chain_state)

    assert KV.fold_keys(staging_kv, :pending, <<>>, 0, fn _, c -> c + 1 end) == 0
    :ok = stop_supervised!(name)
  end

  test "unconnected blocks held in pending ETS spill to disk on clean shutdown and survive restart",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    b1 = BB.build(p.genesis.header, [BB.coinbase(1, 50 * @coin)])
    b2 = BB.build(b1.header, [BB.coinbase(2, 50 * @coin)])
    b3 = BB.build(b2.header, [BB.coinbase(3, 50 * @coin)])

    %{name: name1, n: n1} = TestNode.start(dir, assume_valid: "0")
    staging_kv1 = Runtime.staging_kv(name1)

    {:ok, _} = Headers.process_headers(n1.headers, [b1.header, b2.header, b3.header])
    assert {:ok, :stored} = State.submit_block(n1.chain_state, b3, requested: true)
    assert {:ok, :stored} = State.submit_block(n1.chain_state, b2, requested: true)
    assert State.tip(n1.chain_state).height == 0

    # While running, b2 and b3 are purely in memory (0 disk :pending rows).
    assert KV.fold_keys(staging_kv1, :pending, <<>>, 0, fn _, c -> c + 1 end) == 0

    # Clean shutdown spills b2 and b3 to staging :pending.
    :ok = stop_supervised!(name1)

    # Restart and supply only b1 -> b1, b2, b3 all connect!
    %{name: name2, n: n2} = TestNode.start(dir, assume_valid: "0")
    staging_kv2 = Runtime.staging_kv(name2)
    {:ok, _} = Headers.process_headers(n2.headers, [b1.header, b2.header, b3.header])
    assert {:ok, :connected} = State.submit_block(n2.chain_state, b1, requested: true)
    wait_until(fn -> State.tip(n2.chain_state).hash == b3.header.hash end, 10_000)
    :ok = State.commit_now(n2.chain_state)
    assert KV.fold_keys(staging_kv2, :pending, <<>>, 0, fn _, c -> c + 1 end) == 0
    :ok = stop_supervised!(name2)
  end
end
