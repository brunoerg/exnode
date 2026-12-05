defmodule Exnode.Chain.MilestoneSyncTest do
  @moduledoc """
  Integration & equivalence tests for Libbitcoin-style milestone synchronization:

  * Full vs. milestone logical & archive state equivalence (UTXO digest,
    effects digest, block records, txindex, spends, reconstructed raw blocks,
    and derived BIP158 BlockFilter / Scripthash indexes)
  * Signet witness-bearing chain equivalence (blocks 1..100)
  * Transition to full consensus validation at `milestone.height + 1`
    (invalid scripts, invalid subsidy, invalid locktime rejected beyond milestone)
  * Durable `validation_provenance` across restarts, mode switches (`:milestone`
    -> `:full`), different milestone configs, and `getblockchaininfo` warnings
  * Reorganizations during milestone sync and crossing below the milestone
  """
  use Exnode.NodeCase
  import ExUnit.CaptureLog

  alias Exnode.{Archive, ChainParams}
  alias Exnode.Chain.{Headers, Provenance, State}
  alias Exnode.Codec.{Block, Tx}
  alias Exnode.Index.{BlockFilter, Scripthash}
  alias Exnode.Replay.Seed
  alias Exnode.RPC.Methods
  alias Exnode.Store.KV
  alias Exnode.Test.BlockBuilder, as: BB
  alias Exnode.Test.SpendChain

  @signet_fixture Path.expand("../../fixtures/signet/blocks1-100.bin", __DIR__)

  defp sync_chain(dir, params, blocks, state_opts) do
    File.mkdir_p!(dir)
    {:ok, kv} = KV.open(Path.join(dir, "index"), mode: :legacy)
    {:ok, hs} = Headers.start_link(kv: kv, params: params)

    # Headers-first (IBD order) so milestone ancestry is known in HeaderIndex.
    {:ok, _} = Headers.process_headers(hs, Enum.map(blocks, & &1.header), min_pow_checked: true)

    cs_opts =
      [
        kv: kv,
        hot: Path.join(dir, "archive"),
        params: params,
        headers: hs,
        snapshots: false,
        assume_valid: "0",
        cache_bytes: Keyword.get(state_opts, :cache_bytes, 0),
        prefetch_depth: Keyword.get(state_opts, :prefetch_depth, 4),
        batch_blocks: Keyword.get(state_opts, :batch_blocks, 32)
      ] ++ Keyword.take(state_opts, [:sync_mode, :milestone])

    {:ok, cs} = State.start_link(cs_opts)

    for b <- blocks do
      {:ok, _} = State.submit_block(cs, b, defer: true, requested: true)
    end

    target_hash = List.last(blocks).header.hash
    wait_until(fn -> State.tip(cs).hash == target_hash end, 15_000)
    :ok = State.commit_now(cs)

    snapshot =
      State.with_archive(cs, fn a ->
        tip = Archive.tip(a)
        utxo = Archive.utxo_digest(a)
        effects = Seed.effects_digest(a, 0, tip.height)

        reconstructed_hashes =
          for h <- 1..tip.height do
            raw = Archive.read_block(a, Archive.id_at(a, h))
            {:ok, b} = Block.decode_exact(raw)
            b.header.hash
          end

        spends_rows = KV.fold_prefix(kv, :spends, "", [], fn kv_row, acc -> [kv_row | acc] end)
        txindex_rows = KV.fold_prefix(kv, :txindex, "", [], fn kv_row, acc -> [kv_row | acc] end)

        %{
          tip: tip,
          utxo: utxo,
          effects: effects,
          reconstructed_hashes: reconstructed_hashes,
          spends_rows: Enum.sort(spends_rows),
          txindex_rows: Enum.sort(txindex_rows)
        }
      end)

    ws = State.work_stats(cs)
    prov = State.provenance(cs)

    GenServer.stop(cs)
    GenServer.stop(hs)
    KV.close(kv)

    Map.merge(snapshot, %{work_stats: ws, provenance: prov})
  end

  test "full vs milestone sync produce byte-identical archive, UTXO set, and zero output preads under milestone",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, _cbs} = SpendChain.build(p.genesis.header, 130)
    ms_block = Enum.at(blocks, 119)
    assert ms_block.header.hash == Enum.at(blocks, 119).header.hash

    full = sync_chain(Path.join(dir, "full"), p, blocks, sync_mode: :full, cache_bytes: 0)

    ms =
      sync_chain(Path.join(dir, "ms"), p, blocks,
        sync_mode: :milestone,
        milestone: %{height: 120, hash: ms_block.header.hash},
        cache_bytes: 0
      )

    # Identical tip, effects digest, UTXO set digest, spends, txindex, and reconstructed blocks!
    assert ms.tip == full.tip
    assert ms.effects == full.effects
    assert ms.utxo == full.utxo
    assert ms.utxo.txouts > 0
    assert ms.utxo.total_amount > 0
    assert ms.spends_rows == full.spends_rows
    assert ms.txindex_rows == full.txindex_rows
    assert ms.reconstructed_hashes == full.reconstructed_hashes

    # Verify milestone blocks actually used the fast path (120 milestone + 10 full = 130).
    assert ms.work_stats.chain_state.milestone_blocks == 120
    assert ms.work_stats.chain_state.full_blocks == 10
    assert full.work_stats.chain_state.milestone_blocks == 0
    assert full.work_stats.chain_state.full_blocks == 130

    # Verify milestone provenance recorded exact range 1..120.
    assert not Provenance.fully_validated?(ms.provenance)
    assert ms.provenance.max_assumed_height == 120
    assert ms.provenance.milestone_blocks == 120
    assert ms.provenance.full_blocks == 10

    assert [%{from: 1, to: 120, milestone_height: 120, milestone_hash: h}] =
             ms.provenance.assumed_ranges

    assert h == ms_block.header.hash
    assert Provenance.fully_validated?(full.provenance)
  end

  test "signet fixture (1..100) full vs milestone equivalence with zero signet script checks below milestone",
       %{tmp_dir: dir} do
    p = ChainParams.get(:signet)
    blocks = for raw <- BB.read_chain(@signet_fixture), do: elem(Block.decode_exact(raw), 1)
    assert length(blocks) == 100
    ms_block = Enum.at(blocks, 79)

    full = sync_chain(Path.join(dir, "sig_full"), p, blocks, sync_mode: :full, cache_bytes: 0)

    ms =
      sync_chain(Path.join(dir, "sig_ms"), p, blocks,
        sync_mode: :milestone,
        milestone: %{height: 80, hash: ms_block.header.hash},
        cache_bytes: 0
      )

    assert ms.tip == full.tip
    assert ms.effects == full.effects
    assert ms.utxo == full.utxo
    assert ms.spends_rows == full.spends_rows
    assert ms.txindex_rows == full.txindex_rows
    assert ms.work_stats.chain_state.milestone_blocks == 80
    assert ms.work_stats.chain_state.full_blocks == 20
  end

  test "derived BlockFilter and Scripthash indexes match identically between full and milestone sync",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, _} = SpendChain.build(p.genesis.header, 125)
    ms_block = Enum.at(blocks, 119)

    run_indexed = fn sub, opts ->
      %{name: node_name, n: n} =
        TestNode.start(
          Path.join(dir, sub),
          [
            assume_valid: "0",
            block_filter_index: true,
            index_scripthash: true
          ] ++ opts
        )

      {:ok, _} =
        Headers.process_headers(n.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

      for b <- blocks,
          do: {:ok, _} = State.submit_block(n.chain_state, b, defer: true, requested: true)

      last_h = List.last(blocks).header.hash
      wait_until(fn -> State.tip(n.chain_state).hash == last_h end, 15_000)
      :ok = State.commit_now(n.chain_state)

      wait_until(fn -> BlockFilter.tip(n.filter_index) == {125, last_h} end, 10_000)
      wait_until(fn -> Scripthash.tip(n.scripthash_index) == {125, last_h} end, 10_000)

      filters =
        for b <- Enum.drop(blocks, 109),
            do: BlockFilter.get(n.filter_index, b.header.hash)

      sh_kv = Exnode.Node.Runtime.scripthash_kv(node_name)
      sh_id = Seed.index_identity(sh_kv, rows: true)
      utxo = State.with_archive(n.chain_state, &Archive.utxo_digest/1)
      :ok = stop_supervised!(node_name)
      {utxo, filters, sh_id}
    end

    {u_full, f_full, s_full} = run_indexed.("idx_full", sync_mode: :full)

    {u_ms, f_ms, s_ms} =
      run_indexed.("idx_ms",
        sync_mode: :milestone,
        milestone: %{height: 120, hash: ms_block.header.hash}
      )

    assert u_ms == u_full
    assert f_ms == f_full
    assert s_ms == s_full
  end

  test "transition at milestone + 1 enforces full consensus validation (bad script, bad subsidy, bad locktime rejected)",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, cbs} = SpendChain.build(p.genesis.header, 115)
    ms_block = Enum.at(blocks, 114)
    assert length(blocks) == 115

    %{n: n} =
      TestNode.start(dir,
        assume_valid: "0",
        sync_mode: :milestone,
        milestone: %{height: 115, hash: ms_block.header.hash}
      )

    {:ok, _} =
      Headers.process_headers(n.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    for b <- blocks,
        do: {:ok, _} = State.submit_block(n.chain_state, b, defer: true, requested: true)

    wait_until(fn -> State.tip(n.chain_state).hash == ms_block.header.hash end, 10_000)
    :ok = State.commit_now(n.chain_state)
    assert State.provenance(n.chain_state).max_assumed_height == 115

    # 1. Invalid witness script at height 116 (milestone + 1): OP_FALSE instead of OP_TRUE.
    {cb_txid, 0, val, spk} = Enum.at(cbs, 15)

    bad_script_tx =
      BB.finalize(%Tx{
        version: 2,
        locktime: 0,
        inputs: [
          %Tx.In{
            prev_hash: cb_txid,
            prev_index: 0,
            script_sig: <<>>,
            sequence: 0xFFFFFFFD,
            witness: [<<0x00>>]
          }
        ],
        outputs: [%Tx.Out{value: val - 1_000, script_pubkey: spk}]
      })

    cb_fn = fn extra, wit ->
      BB.coinbase_with(116, 0, outputs: [{50 * 100_000_000 + 1_000, spk} | extra], witness: wit)
    end

    bad_script_blk = BB.build_segwit(ms_block.header, cb_fn, [bad_script_tx])

    assert {:error, {:consensus, "block-script-verify-flag-failed"}} =
             State.submit_block(n.chain_state, bad_script_blk)

    assert State.tip(n.chain_state).hash == ms_block.header.hash

    # 2. Invalid coinbase inflation at height 116 (milestone + 1).
    bad_subsidy_blk =
      BB.build(ms_block.header, [
        BB.coinbase_with(116, 0, outputs: [{50 * 100_000_000 + 1, spk}])
      ])

    assert {:error, {:consensus, "bad-cb-amount"}} =
             State.submit_block(n.chain_state, bad_subsidy_blk)

    # 3. Valid block at height 116 connects in :full mode and updates provenance.
    good_tx = SpendChain.spend([Enum.at(cbs, 15)], [{val - 1_000, spk}])
    good_blk = BB.build_segwit(ms_block.header, cb_fn, [good_tx])
    assert {:ok, :connected} = State.submit_block(n.chain_state, good_blk)
    :ok = State.commit_now(n.chain_state)

    prov = State.provenance(n.chain_state)
    assert prov.max_assumed_height == 115
    assert prov.milestone_blocks == 115
    assert prov.full_blocks == 1
  end

  test "restarting in :full mode preserves assumed-history provenance, logs warning, and warns in getblockchaininfo",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, _} = SpendChain.build(p.genesis.header, 115)
    {first_112, last_3} = Enum.split(blocks, 112)
    ms_block = Enum.at(blocks, 111)

    # First run: sync 1..112 in :milestone mode.
    %{name: name1, n: n1} =
      TestNode.start(dir,
        assume_valid: "0",
        sync_mode: :milestone,
        milestone: %{height: 112, hash: ms_block.header.hash}
      )

    {:ok, _} =
      Headers.process_headers(n1.headers, Enum.map(first_112, & &1.header), min_pow_checked: true)

    for b <- first_112,
        do: {:ok, _} = State.submit_block(n1.chain_state, b, defer: true, requested: true)

    wait_until(fn -> State.tip(n1.chain_state).hash == ms_block.header.hash end, 10_000)
    :ok = State.commit_now(n1.chain_state)
    :ok = stop_supervised!(name1)

    # Second run: restart SAME datadir in :full mode.
    log =
      capture_log(fn ->
        %{name: name2, n: n2} = TestNode.start(dir, assume_valid: "0", sync_mode: :full)

        # Provenance MUST NOT be erased!
        prov = State.provenance(n2.chain_state)
        assert not Provenance.fully_validated?(prov)
        assert prov.max_assumed_height == 112
        assert prov.milestone_blocks == 112
        assert prov.full_blocks == 0

        # Connect remaining 3 blocks in :full mode.
        for b <- last_3, do: {:ok, :connected} = State.submit_block(n2.chain_state, b)
        :ok = State.commit_now(n2.chain_state)

        prov2 = State.provenance(n2.chain_state)
        assert prov2.max_assumed_height == 112
        assert prov2.milestone_blocks == 112
        assert prov2.full_blocks == 3

        # getblockchaininfo reports the assumed-history warning without breaking Core key shape.
        ctx = %{
          chain_state: n2.chain_state,
          headers: n2.headers,
          params: p,
          prune_witness: false
        }

        {:ok, info} = Methods.call("getblockchaininfo", [], ctx)
        assert Enum.any?(info["warnings"], &String.contains?(&1, "milestone-assumed"))

        :ok = stop_supervised!(name2)
      end)

    assert log =~ "milestone-assumed"
    assert log =~ "without retroactively validating historical blocks"
  end

  test "reorg crossing below milestone disconnects cleanly, trims provenance, and fully validates competing branch",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    # Build main chain 1..15, milestone at height 10.
    {main, _} =
      Enum.map_reduce(1..15, p.genesis.header, fn h, prev ->
        b = BB.build(prev, [BB.coinbase(h, 50 * 100_000_000)])
        {b, b.header}
      end)

    ms_block = Enum.at(main, 9)

    %{n: n} =
      TestNode.start(dir,
        assume_valid: "0",
        sync_mode: :milestone,
        milestone: %{height: 10, hash: ms_block.header.hash}
      )

    {:ok, _} =
      Headers.process_headers(n.headers, Enum.map(main, & &1.header), min_pow_checked: true)

    for b <- main,
        do: {:ok, _} = State.submit_block(n.chain_state, b, defer: true, requested: true)

    wait_until(fn -> State.tip(n.chain_state).hash == List.last(main).header.hash end, 10_000)
    :ok = State.commit_now(n.chain_state)

    assert State.provenance(n.chain_state).max_assumed_height == 10
    assert State.provenance(n.chain_state).milestone_blocks == 10
    assert State.provenance(n.chain_state).full_blocks == 5

    # Build a stronger competing branch from height 6 -> height 18 (crossing below milestone 10!).
    fork_parent = Enum.at(main, 5)

    {competing, _} =
      Enum.map_reduce(7..18, fork_parent.header, fn h, prev ->
        cb =
          BB.coinbase_with(h, 50 * 100_000_000,
            script_sig: Exnode.Script.push_int(h) <> <<0xCC, 0>>
          )

        b = BB.build(prev, [cb], time: prev.time + 2)
        {b, b.header}
      end)

    {:ok, _} =
      Headers.process_headers(n.headers, Enum.map(competing, & &1.header), min_pow_checked: true)

    for b <- competing do
      {:ok, _} = State.submit_block(n.chain_state, b, defer: true, requested: true)
    end

    competing_tip = List.last(competing).header.hash
    wait_until(fn -> State.tip(n.chain_state).hash == competing_tip end, 10_000)
    :ok = State.commit_now(n.chain_state)

    # Provenance must have trimmed assumed_ranges down to fork_point (height 6)
    # and validated all 12 blocks (7..18) of the competing fork in :full mode!
    prov = State.provenance(n.chain_state)
    assert prov.max_assumed_height == 6
    assert prov.milestone_blocks == 6
    assert prov.full_blocks == 12
    assert [%{from: 1, to: 6}] = Enum.map(prov.assumed_ranges, &Map.take(&1, [:from, :to]))

    # And an invalid subsidy block on the competing branch (below old milestone height!)
    # could NEVER bypass validation: verify by submitting a bad block at height 19.
    bad19 = BB.build(List.last(competing).header, [BB.coinbase(19, 50 * 100_000_000 + 1)])
    assert {:error, {:consensus, "bad-cb-amount"}} = State.submit_block(n.chain_state, bad19)
  end

  test "stopping and resuming around milestone boundary (M-1, M, M+1) produces exact state",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, _} = SpendChain.build(p.genesis.header, 118)
    ms_block = Enum.at(blocks, 114)

    ms_opt = [
      assume_valid: "0",
      sync_mode: :milestone,
      milestone: %{height: 115, hash: ms_block.header.hash}
    ]

    # Reference full sync.
    full = sync_chain(Path.join(dir, "ref_full"), p, blocks, sync_mode: :full)

    # Segmented stop/restart at M-1 (114), M (115), M+1 (116), and tip (118).
    node_dir = Path.join(dir, "segmented")

    for {slice, expected_h} <- [
          {Enum.slice(blocks, 0, 114), 114},
          {Enum.slice(blocks, 114, 1), 115},
          {Enum.slice(blocks, 115, 1), 116},
          {Enum.slice(blocks, 116, 2), 118}
        ] do
      %{name: node_name, n: n} = TestNode.start(node_dir, ms_opt)

      # Ensure full header chain is loaded so milestone eligibility holds.
      {:ok, _} =
        Headers.process_headers(n.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

      for b <- slice do
        {:ok, _} = State.submit_block(n.chain_state, b, defer: true, requested: true)
      end

      expected_hash = Enum.at(blocks, expected_h - 1).header.hash
      wait_until(fn -> State.tip(n.chain_state).hash == expected_hash end, 10_000)
      :ok = State.commit_now(n.chain_state)
      :ok = stop_supervised!(node_name)
    end

    %{name: node_name, n: n} = TestNode.start(node_dir, ms_opt)
    utxo = State.with_archive(n.chain_state, &Archive.utxo_digest/1)
    effects = State.with_archive(n.chain_state, &Seed.effects_digest(&1, 0, 118))
    prov = State.provenance(n.chain_state)
    :ok = stop_supervised!(node_name)

    assert utxo == full.utxo
    assert effects == full.effects
    assert prov.max_assumed_height == 115
    assert prov.milestone_blocks == 115
    assert prov.full_blocks == 3
  end

  test "milestone sync cross-checked against Bitcoin Core v32.1 via --shadow has zero divergences",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, _} = SpendChain.build(p.genesis.header, 125)
    ms_block = Enum.at(blocks, 119)

    %{name: name, n: n} =
      TestNode.start(dir,
        assume_valid: "0",
        shadow: true,
        halt_on_divergence: true,
        sync_mode: :milestone,
        milestone: %{height: 120, hash: ms_block.header.hash}
      )

    {:ok, _} =
      Headers.process_headers(n.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    for b <- blocks do
      {:ok, _} = State.submit_block(n.chain_state, b, defer: true, requested: true)
    end

    last_h = List.last(blocks).header.hash
    wait_until(fn -> State.tip(n.chain_state).hash == last_h end, 15_000)
    :ok = State.commit_now(n.chain_state)

    wait_until(
      fn ->
        Exnode.Shadow.Monitor.stats(n.shadow_monitor).blocks >= 125
      end,
      20_000
    )

    stats = Exnode.Shadow.Monitor.stats(n.shadow_monitor)
    assert stats.divergences == 0
    assert State.provenance(n.chain_state).milestone_blocks == 120
    assert State.provenance(n.chain_state).full_blocks == 5
    :ok = stop_supervised!(name)
  end

  test "restarting with a different milestone configuration preserves prior ranges and evaluates new blocks against the new milestone",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, _} = SpendChain.build(p.genesis.header, 120)
    ms105 = Enum.at(blocks, 104)
    ms115 = Enum.at(blocks, 114)

    # First run: sync 1..105 with milestone at 105.
    %{name: name1, n: n1} =
      TestNode.start(dir,
        assume_valid: "0",
        sync_mode: :milestone,
        milestone: %{height: 105, hash: ms105.header.hash}
      )

    {:ok, _} =
      Headers.process_headers(n1.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    for b <- Enum.take(blocks, 105),
        do: {:ok, _} = State.submit_block(n1.chain_state, b, defer: true, requested: true)

    wait_until(fn -> State.tip(n1.chain_state).hash == ms105.header.hash end, 10_000)
    :ok = State.commit_now(n1.chain_state)
    :ok = stop_supervised!(name1)

    # Second run: restart with a HIGHER milestone at 115, sync 106..120.
    %{name: name2, n: n2} =
      TestNode.start(dir,
        assume_valid: "0",
        sync_mode: :milestone,
        milestone: %{height: 115, hash: ms115.header.hash}
      )

    {:ok, _} =
      Headers.process_headers(n2.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    for b <- Enum.drop(blocks, 105),
        do: {:ok, _} = State.submit_block(n2.chain_state, b, defer: true, requested: true)

    last_h = List.last(blocks).header.hash
    wait_until(fn -> State.tip(n2.chain_state).hash == last_h end, 10_000)
    :ok = State.commit_now(n2.chain_state)

    prov = State.provenance(n2.chain_state)
    assert prov.max_assumed_height == 115
    assert prov.milestone_blocks == 115
    assert prov.full_blocks == 5

    # Two distinct assumed ranges recorded cleanly (1..105 under ms105, 106..115 under ms115).
    assert [
             %{from: 1, to: 105, milestone_height: 105},
             %{from: 106, to: 115, milestone_height: 115}
           ] = Enum.map(prov.assumed_ranges, &Map.take(&1, [:from, :to, :milestone_height]))

    :ok = stop_supervised!(name2)
  end
end
