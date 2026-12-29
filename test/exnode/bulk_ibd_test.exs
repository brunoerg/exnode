defmodule Exnode.BulkIBDTest do
  @moduledoc """
  Verification suite for Track 2 / Path B (`Exnode.BulkIBD`):
  * 100% byte-identical canonical store equivalence vs `:full` sync (regtest +
    Signet witness-bearing fixture), across `buckets` = 1, 16, 64 (and 256 when
    FD limit permits)
  * Witness-skip mode (`skip_witness: true, prune_keep: 5`) + Provenance
  * Seamless handover to a real `Exnode.Node` for full validation of `M + 1 .. tip`
  * Intra-block spend ordering (forward spend passes, backward spend fails)
  * Fail-closed rejection of missing inputs, global double-spends, tampered
    blocks, and milestone hash mismatches (retaining `flush.lock`)
  """
  use Exnode.NodeCase

  alias Exnode.{Archive, BulkIBD, ChainParams, FdBudget, Node}
  alias Exnode.Chain.{Headers, Provenance, State}
  alias Exnode.Codec.Block
  alias Exnode.Replay.Seed
  alias Exnode.Store.{FileLock, Guard, KV, Snapshot}
  alias Exnode.Test.BlockBuilder, as: BB
  alias Exnode.Test.{Fifo, SpendChain}

  @signet_fixture Path.expand("../fixtures/signet/blocks1-100.bin", __DIR__)

  defp sync_full_canonical(chain_dir, params, blocks) do
    File.mkdir_p!(chain_dir)
    {:ok, kv} = KV.open(Path.join(chain_dir, "index"), mode: :canonical)
    {:ok, skv} = KV.open(Path.join(chain_dir, "staging"), mode: :staging)
    {:ok, hs} = Headers.start_link(kv: kv, staging_kv: skv, params: params)

    {:ok, _} = Headers.process_headers(hs, Enum.map(blocks, & &1.header), min_pow_checked: true)

    {:ok, cs} =
      State.start_link(
        kv: kv,
        staging_kv: skv,
        hot: Path.join(chain_dir, "archive"),
        params: params,
        headers: hs,
        snapshots: false,
        assume_valid: "0",
        cache_bytes: 0,
        prefetch_depth: 4,
        batch_blocks: 32
      )

    for b <- blocks do
      {:ok, _} = State.submit_block(cs, b, defer: true, requested: true)
    end

    target_hash = List.last(blocks).header.hash
    wait_until(fn -> State.tip(cs).hash == target_hash end, 15_000)
    :ok = State.commit_now(cs)

    GenServer.stop(cs)
    GenServer.stop(hs)
    KV.close(skv)
    KV.close(kv)
    :ok
  end

  defp inspect_canonical_store(chain_dir, params) do
    {:ok, kv} = KV.open(Path.join(chain_dir, "index"), mode: :canonical)

    a =
      Archive.open(kv, Path.join(chain_dir, "archive"), nil, params.genesis,
        segwit_height: params.segwit_height
      )

    try do
      tip = Archive.tip(a)
      utxo = Archive.utxo_digest(a)
      effects = Seed.effects_digest(a, 0, tip.height)

      reconstructed =
        for h <- 1..tip.height do
          id = Archive.id_at(a, h)
          Archive.read_block(a, id)
        end

      dump_cf = fn cf ->
        KV.fold_prefix(kv, cf, <<>>, [], fn row, acc -> [row | acc] end)
        |> Enum.sort()
      end

      blocks_decoded =
        dump_cf.(:blocks)
        |> Enum.map(fn {k, v} -> {k, :erlang.binary_to_term(v)} end)

      {:ok, archive_meta_bin} = KV.get(kv, :meta, "archive")
      {:ok, headers_count_bin} = KV.get(kv, :meta, Headers.headers_count_key())

      ntx_rows =
        KV.fold_prefix(kv, :meta, "ntx", [], fn row, acc -> [row | acc] end)
        |> Enum.sort()

      %{
        tip: tip,
        utxo: utxo,
        effects: effects,
        reconstructed: reconstructed,
        txindex: dump_cf.(:txindex),
        spends: dump_cf.(:spends),
        blocks: blocks_decoded,
        blockhash: dump_cf.(:blockhash),
        locs: dump_cf.(:locs),
        headers: dump_cf.(:headers),
        ntx: ntx_rows,
        headers_count: headers_count_bin,
        archive_meta: :erlang.binary_to_term(archive_meta_bin),
        provenance: Provenance.load(kv)
      }
    after
      Archive.close(a)
      KV.close(kv)
    end
  end

  test "regtest 125-block BulkIBD produces 100% byte-identical canonical store vs :full sync",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, _cbs} = SpendChain.build(p.genesis.header, 125)
    ms_block = List.last(blocks)
    milestone = %{height: 125, hash: ms_block.header.hash}

    full_dir = Path.join(dir, "full")
    :ok = sync_full_canonical(full_dir, p, blocks)
    full = inspect_canonical_store(full_dir, p)

    # Test multiple bucket counts: 1 (single-bucket), 16 (multi-byte txid[0]), and 256 (single-byte txid[0])
    bucket_cases =
      case FdBudget.soft_limit() do
        limit when limit == :infinity or (is_integer(limit) and limit >= 1024) -> [1, 16, 256]
        _ -> [1, 16, 64]
      end

    for buckets <- bucket_cases do
      bulk_dir = Path.join(dir, "bulk_b#{buckets}")

      {:ok, stats} =
        BulkIBD.ingest_blocks(bulk_dir, p, blocks, milestone,
          buckets: buckets,
          spend_ranges: 8,
          undo_buckets: 8
        )

      assert stats.blocks == 125
      assert stats.txs >= 125
      assert stats.inputs > 0
      assert stats.outputs > 0

      # Clean-closed canonical store + snapshot present + temp dir removed
      assert Guard.inspect_lock(bulk_dir) == :clean
      assert Snapshot.latest_valid(bulk_dir) != nil
      refute File.exists?(Path.join(bulk_dir, "bulk_ibd_tmp"))
      refute BulkIBD.incomplete?(bulk_dir)

      bulk = inspect_canonical_store(bulk_dir, p)

      assert bulk.tip == full.tip
      assert bulk.utxo == full.utxo
      assert bulk.effects == full.effects
      assert bulk.reconstructed == full.reconstructed
      assert bulk.txindex == full.txindex
      assert bulk.spends == full.spends
      assert bulk.blocks == full.blocks
      assert bulk.blockhash == full.blockhash
      assert bulk.locs == full.locs
      assert bulk.headers == full.headers
      assert bulk.ntx == full.ntx
      assert bulk.headers_count == full.headers_count
      assert bulk.archive_meta == full.archive_meta

      # Provenance accurately marks 1..125 as milestone-assumed
      refute Provenance.fully_validated?(bulk.provenance)
      assert bulk.provenance.milestone_blocks == 125
      assert bulk.provenance.full_blocks == 0
      assert bulk.provenance.max_assumed_height == 125
    end
  end

  test "signet witness-bearing fixture (1..100) raw-binary BulkIBD is 100% byte-identical to :full sync",
       %{tmp_dir: dir} do
    p = ChainParams.get(:signet)
    raws = BB.read_chain(@signet_fixture)
    blocks = Enum.map(raws, fn raw -> elem(Block.decode_exact(raw), 1) end)
    assert length(blocks) == 100
    ms_block = List.last(blocks)
    milestone = %{height: 100, hash: ms_block.header.hash}

    full_dir = Path.join(dir, "sig_full")
    :ok = sync_full_canonical(full_dir, p, blocks)
    full = inspect_canonical_store(full_dir, p)

    bulk_dir = Path.join(dir, "sig_bulk")

    # Pass raw wire binaries directly (tests parallel decoding in Phase 1)
    {:ok, stats} = BulkIBD.ingest_blocks(bulk_dir, p, raws, milestone)
    assert stats.blocks == 100
    assert Guard.inspect_lock(bulk_dir) == :clean

    bulk = inspect_canonical_store(bulk_dir, p)
    assert bulk.tip == full.tip
    assert bulk.utxo == full.utxo
    assert bulk.effects == full.effects
    assert bulk.reconstructed == full.reconstructed
    assert bulk.txindex == full.txindex
    assert bulk.spends == full.spends
    assert bulk.blocks == full.blocks
    assert bulk.headers == full.headers
    assert bulk.archive_meta == full.archive_meta
  end

  test "witness-skip mode omits witnesses <= M - prune_keep and retains witnesses for tail blocks",
       %{tmp_dir: dir} do
    p = ChainParams.get(:signet)
    raws = BB.read_chain(@signet_fixture)
    blocks = Enum.map(raws, fn raw -> elem(Block.decode_exact(raw), 1) end)
    ms_block = List.last(blocks)
    milestone = %{height: 100, hash: ms_block.header.hash}

    full_dir = Path.join(dir, "sig_full_wit")
    :ok = sync_full_canonical(full_dir, p, blocks)
    full = inspect_canonical_store(full_dir, p)

    bulk_dir = Path.join(dir, "sig_skip_wit")

    {:ok, _stats} =
      BulkIBD.ingest_blocks(bulk_dir, p, raws, milestone,
        skip_witness: true,
        prune_keep: 5
      )

    bulk = inspect_canonical_store(bulk_dir, p)
    assert bulk.tip == full.tip
    assert bulk.utxo == full.utxo
    assert bulk.txindex == full.txindex
    assert bulk.spends == full.spends

    # Blocks 1..95 have witness_omitted: true; blocks 96..100 retain full witness
    blocks_by_id = Map.new(bulk.blocks, fn {<<id::32>>, rec} -> {id, rec} end)

    for h <- 1..95 do
      assert Map.get(blocks_by_id[h], :witness_omitted) == true
      refute Map.has_key?(blocks_by_id[h], :wseg)
    end

    for h <- 96..100 do
      refute Map.get(blocks_by_id[h], :witness_omitted, false)
      assert Map.has_key?(blocks_by_id[h], :wseg)
      assert Map.has_key?(blocks_by_id[h], :wloc)
    end

    assert bulk.provenance.milestone_blocks == 100
    assert bulk.provenance.witness_omitted_blocks == 95
  end

  test "seamless handover to Exnode.Node for full validation of M+1..tip (including rejecting invalid block)",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, _cbs} = SpendChain.build(p.genesis.header, 130)
    {bulk_blocks, tail_blocks} = Enum.split(blocks, 120)
    ms_block = List.last(bulk_blocks)

    # Full reference over all 130 blocks
    full_dir = Path.join(dir, "full_130")
    :ok = sync_full_canonical(full_dir, p, blocks)
    full = inspect_canonical_store(full_dir, p)

    # Bulk-ingest 1..120 into <datadir>/regtest
    datadir = Path.join(dir, "node_data")
    chain_dir = Path.join(datadir, "regtest")

    {:ok, _stats} =
      BulkIBD.ingest_blocks(
        chain_dir,
        p,
        bulk_blocks,
        %{height: 120, hash: ms_block.header.hash}
      )

    # Boot real Exnode.Node on that exact datadir and sync 121..130 under :full consensus
    node_name = :"BulkHandoverNode_#{System.unique_integer([:positive])}"

    {:ok, _sup} =
      Node.start_link(
        name: node_name,
        chain: :regtest,
        datadir: datadir,
        connect: [],
        assume_valid: "0"
      )

    names = Node.names(node_name)

    try do
      assert State.tip(names.chain_state).height == 120
      assert State.tip(names.chain_state).hash == ms_block.header.hash

      {:ok, _} =
        Headers.process_headers(names.headers, Enum.map(tail_blocks, & &1.header),
          min_pow_checked: true
        )

      for b <- tail_blocks do
        {:ok, _} = State.submit_block(names.chain_state, b, requested: true)
      end

      tip130 = List.last(tail_blocks)
      wait_until(fn -> State.tip(names.chain_state).hash == tip130.header.hash end, 15_000)

      # Craft an invalid block at height 131 (excessive coinbase subsidy) and ensure full mode rejects it
      bad_cb = BB.coinbase(131, 99_999_999_999_999)
      bad_131 = BB.build(tip130.header, [bad_cb])
      {:ok, _} = Headers.process_headers(names.headers, [bad_131.header], min_pow_checked: true)
      assert {:error, _} = State.submit_block(names.chain_state, bad_131, requested: true)
      assert State.tip(names.chain_state).height == 130

      prov = State.provenance(names.chain_state)
      assert prov.milestone_blocks == 120
      assert prov.full_blocks == 10
      assert prov.max_assumed_height == 120
    after
      Node.stop(node_name)
    end

    assert Guard.inspect_lock(chain_dir) == :clean

    handed = inspect_canonical_store(chain_dir, p)
    assert handed.tip == full.tip
    assert handed.utxo == full.utxo
    assert handed.effects == full.effects
    assert handed.txindex == full.txindex
    assert handed.spends == full.spends
  end

  test "intra-block spend ordering: forward spend succeeds, backward spend fails closed",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    # Block 1: coinbase with spendable OP_TRUE output
    cb1 = BB.coinbase(1, 5_000_000_000)
    b1 = BB.build(p.genesis.header, [cb1])

    # Block 2: tx1 spends cb1:0 -> creates tx1:0; tx2 spends tx1:0
    tx1 = BB.spend_op_true(cb1.txid, 0, 4_999_999_000)
    tx2 = BB.spend_op_true(tx1.txid, 0, 4_999_998_000)

    b2_fwd = BB.build(b1.header, [BB.coinbase(2, 5_000_000_000), tx1, tx2])
    fwd_dir = Path.join(dir, "intra_fwd")

    {:ok, stats} =
      BulkIBD.ingest_blocks(
        fwd_dir,
        p,
        [b1, b2_fwd],
        %{height: 2, hash: b2_fwd.header.hash}
      )

    assert stats.blocks == 2
    assert stats.inputs == 2
    assert Guard.inspect_lock(fwd_dir) == :clean

    # Reversed order (tx2 before tx1 in same block) must fail with missing_input
    b2_rev = BB.build(b1.header, [BB.coinbase(2, 5_000_000_000), tx2, tx1])
    rev_dir = Path.join(dir, "intra_rev")

    assert {:error, {:missing_input, 2, _in_id}} =
             BulkIBD.ingest_blocks(
               rev_dir,
               p,
               [b1, b2_rev],
               %{height: 2, hash: b2_rev.header.hash}
             )

    assert Guard.inspect_lock(rev_dir) != :clean
    refute File.exists?(Path.join(rev_dir, "bulk_ibd_tmp"))
  end

  test "fail-closed on missing input, cross-block double-spend, wrong milestone hash, and bad merkle root",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    cb1 = BB.coinbase(1, 5_000_000_000)
    b1 = BB.build(p.genesis.header, [cb1])

    # 1. Missing input (non-existent txid)
    bad_tx = BB.spend_op_true(:binary.copy(<<0x42>>, 32), 0, 1000)
    b2_missing = BB.build(b1.header, [BB.coinbase(2, 5_000_000_000), bad_tx])
    d1 = Path.join(dir, "fail_missing")

    assert {:error, {:missing_input, 2, _}} =
             BulkIBD.ingest_blocks(d1, p, [b1, b2_missing], %{
               height: 2,
               hash: b2_missing.header.hash
             })

    assert Guard.inspect_lock(d1) != :clean
    # The failed run does not keep the store's OS lock.
    assert {:ok, lock} = Exnode.Store.FileLock.try_lock(Guard.os_lock_path(d1))
    Exnode.Store.FileLock.unlock(lock)
    assert BulkIBD.incomplete?(d1)

    # 2. Cross-block double-spend of cb1:0
    sp1 = BB.spend_op_true(cb1.txid, 0, 4_999_999_000)
    sp2 = BB.spend_op_true(cb1.txid, 0, 4_999_998_000)
    b2_ok = BB.build(b1.header, [BB.coinbase(2, 5_000_000_000), sp1])
    b3_ds = BB.build(b2_ok.header, [BB.coinbase(3, 5_000_000_000), sp2])
    d2 = Path.join(dir, "fail_ds")

    assert {:error, {:double_spend, 1}} =
             BulkIBD.ingest_blocks(d2, p, [b1, b2_ok, b3_ds], %{
               height: 3,
               hash: b3_ds.header.hash
             })

    assert Guard.inspect_lock(d2) != :clean
    assert BulkIBD.incomplete?(d2)

    # 3. Milestone hash mismatch
    d3 = Path.join(dir, "fail_ms")

    assert {:error, {:milestone_hash_mismatch, _, _}} =
             BulkIBD.ingest_blocks(d3, p, [b1], %{height: 1, hash: :binary.copy(<<0x99>>, 32)})

    assert Guard.inspect_lock(d3) != :clean
    assert BulkIBD.incomplete?(d3)

    # 4. Tampered Merkle root
    bad_hdr = %{b1.header | merkle_root: :binary.copy(<<0x11>>, 32)}
    bad_b1 = %{b1 | header: bad_hdr}
    d4 = Path.join(dir, "fail_merkle")

    assert {:error, {:block_auth_failed, 1, _}} =
             BulkIBD.ingest_blocks(d4, p, [bad_b1], %{height: 1, hash: bad_b1.header.hash})

    assert Guard.inspect_lock(d4) != :clean
    assert BulkIBD.incomplete?(d4)
  end

  # Phase 1 of a one-block ingest on a process that hands it over and exits.
  defp phase1_elsewhere(chain_dir) do
    p = ChainParams.get(:regtest)
    b1 = BB.build(p.genesis.header, [BB.coinbase(1, 5_000_000_000)])
    me = self()

    Task.async(fn ->
      {:ok, session} =
        BulkIBD.open_session(chain_dir, p, %{height: 1, hash: b1.header.hash}, buckets: 1)

      pre = Archive.pre_encode_block(b1, witness_omitted: false)
      header_bin = Exnode.Codec.Header.encode(b1.header)

      {:ok, session, _} =
        BulkIBD.append_session_block(session, 1, b1.header, header_bin, pre, false)

      {:ok, bundle} = BulkIBD.close_phase1_session(session)
      Guard.hold!(bundle.guard, me)
      bundle
    end)
    |> Task.await()
  end

  test "the store's OS lock is handed over from Phase 1 to Phase 2", %{tmp_dir: dir} do
    bundle = phase1_elsewhere(dir)
    Process.sleep(200)
    assert {:error, :busy} == FileLock.try_lock(Guard.os_lock_path(dir))

    assert {:ok, %{blocks: 1}} = BulkIBD.finish_phase2(bundle)
    assert Guard.inspect_lock(dir) == :clean
    refute BulkIBD.incomplete?(dir)
    assert {:ok, lock} = FileLock.try_lock(Guard.os_lock_path(dir))
    FileLock.unlock(lock)
  end

  test "a killed Phase 2 keeps the OS lock while a worker is in native code", %{tmp_dir: dir} do
    me = self()
    spool = Path.join([dir, "bulk_ibd_tmp", "spools", "tx_000.bin"])

    pid =
      spawn(fn ->
        bundle = phase1_elsewhere(dir)
        # The worker blocks opening it.
        Fifo.make!(spool)
        send(me, :phase2)
        BulkIBD.finish_phase2(bundle)
      end)

    assert_receive :phase2, 10_000
    Process.sleep(500)
    ref = Process.monitor(pid)
    Process.exit(pid, :kill)
    assert_receive {:DOWN, ^ref, :process, _, :killed}, 5_000
    Process.sleep(200)
    assert {:error, :busy} == FileLock.try_lock(Guard.os_lock_path(dir))

    Fifo.release(spool)
    assert {:ok, lock} = FileLock.lock_with_retry(Guard.os_lock_path(dir))
    FileLock.unlock(lock)
    assert BulkIBD.incomplete?(dir)
  end

  test "BIP30 duplicate txid records exact overwritten outputs and matches Archive utxo_digest",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    # Identical coinbase tx in block 1 and block 2 (BIP30-style duplicate txid)
    dup_cb = BB.coinbase_with(1, 5_000_000_000, script_sig: <<0x01, 0x01, 0x00>>)
    b1 = BB.build(p.genesis.header, [dup_cb])
    b2 = BB.build(b1.header, [dup_cb])
    # Block 3 spends dup_cb:0 (must resolve to block 2's occurrence, output_id = 2)
    sp = BB.spend_op_true(dup_cb.txid, 0, 4_999_999_000)
    b3 = BB.build(b2.header, [BB.coinbase(3, 5_000_000_000), sp])

    blocks = [b1, b2, b3]
    ms = %{height: 3, hash: b3.header.hash}

    # Reference via normal milestone sync
    ms_dir = Path.join(dir, "bip30_ms")
    File.mkdir_p!(ms_dir)
    {:ok, kv} = KV.open(Path.join(ms_dir, "index"), mode: :canonical)
    {:ok, skv} = KV.open(Path.join(ms_dir, "staging"), mode: :staging)
    {:ok, hs} = Headers.start_link(kv: kv, staging_kv: skv, params: p)
    {:ok, _} = Headers.process_headers(hs, Enum.map(blocks, & &1.header), min_pow_checked: true)

    {:ok, cs} =
      State.start_link(
        kv: kv,
        staging_kv: skv,
        hot: Path.join(ms_dir, "archive"),
        params: p,
        headers: hs,
        snapshots: false,
        sync_mode: :milestone,
        milestone: ms,
        cache_bytes: 0
      )

    for b <- blocks, do: {:ok, _} = State.submit_block(cs, b, requested: true)
    wait_until(fn -> State.tip(cs).hash == b3.header.hash end, 10_000)
    :ok = State.commit_now(cs)
    GenServer.stop(cs)
    GenServer.stop(hs)
    KV.close(skv)
    KV.close(kv)

    ref = inspect_canonical_store(ms_dir, p)

    bulk_dir = Path.join(dir, "bip30_bulk")
    {:ok, _stats} = BulkIBD.ingest_blocks(bulk_dir, p, blocks, ms, buckets: 16)
    bulk = inspect_canonical_store(bulk_dir, p)

    assert bulk.utxo == ref.utxo
    assert bulk.txindex == ref.txindex
    assert bulk.spends == ref.spends
    assert bulk.blocks == ref.blocks
    assert bulk.archive_meta == ref.archive_meta
    blocks_by_id = Map.new(bulk.blocks, fn {<<id::32>>, rec} -> {id, rec} end)
    assert blocks_by_id[2].overwritten == [1]
    assert bulk.archive_meta.overwritten == []
  end
end
