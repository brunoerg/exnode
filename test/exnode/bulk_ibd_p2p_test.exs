defmodule Exnode.BulkIBD.P2PTest do
  @moduledoc """
  Live TCP P2P end-to-end tests for PR 8 (`Exnode.BulkIBD.P2P`,
  `Exnode.BulkIBD.Receiver`, and `Exnode.P2P.BlockDownload` milestone cap):

  * Live TCP P2P sync of 1..120 spend-heavy regtest blocks from a real seeder
    `Exnode.Node`, verifying 100% canonical store equivalence and seamless
    handover to a real `Exnode.Node` that syncs 121..130 over live P2P under
    `:full` consensus.
  * Live TCP P2P SegWit witness-bearing sync (1..30) with `skip_witness: true,
    prune_keep: 5` (`MSG_BLOCK` over the wire for 1..25, `MSG_WITNESS_BLOCK`
    for 26..30), followed by live P2P handover to `Exnode.Node` for 31..40.
  """
  use Exnode.NodeCase

  alias Exnode.{Archive, BulkIBD, ChainParams, Node}
  alias Exnode.BulkIBD.P2P, as: BulkP2P
  alias Exnode.Chain.{Headers, Provenance, State}
  alias Exnode.Replay.Seed
  alias Exnode.Store.{FileLock, Guard, KV, Snapshot}
  alias Exnode.Test.BlockBuilder, as: BB
  alias Exnode.Test.SpendChain

  defp start_seeder(datadir, chain, blocks) do
    tip = List.last(blocks)
    name = :"BulkSeeder_#{System.unique_integer([:positive])}"

    {:ok, _sup} =
      Node.start_link(
        name: name,
        chain: chain,
        datadir: datadir,
        connect: [],
        listen: 0,
        assume_valid: "0",
        snapshots: false
      )

    n = Node.names(name)

    {:ok, _} =
      Headers.process_headers(n.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    for b <- blocks do
      {:ok, _} = State.submit_block(n.chain_state, b, defer: true, requested: true)
    end

    wait_until(fn -> State.tip(n.chain_state).hash == tip.header.hash end, 20_000)
    :ok = State.commit_now(n.chain_state)
    {name, Node.listen_port(name)}
  end

  defp build_segwit_chain(genesis_header, count) do
    # Build `count` witness-bearing SegWit regtest blocks (each coinbase carries
    # a valid BIP141 witness commitment + witness nonce, plus P2WSH(OP_TRUE)
    # witness spends once mature at height > 100).
    p2wsh_op_true = <<0x00, 0x20>> <> :crypto.hash(:sha256, <<0x51>>)

    {blocks_rev, _prev, _pool} =
      Enum.reduce(1..count, {[], genesis_header, []}, fn h, {acc, prev, pool} ->
        {txs, pool} =
          if h > 101 and pool != [] do
            [{txid, vout, val} | rest] = pool
            out_v = val - 1_000

            tx =
              BB.tx(
                [{txid, vout, witness: [<<0x51>>]}],
                [{out_v, p2wsh_op_true}]
              )

            {[tx], rest ++ [{tx.txid, 0, out_v}]}
          else
            {[], pool}
          end

        cb_fun = fn extra_outs, witness ->
          BB.coinbase_with(h, 5_000_000_000,
            outputs: [{5_000_000_000, p2wsh_op_true} | extra_outs],
            witness: witness
          )
        end

        blk = BB.build_segwit(prev, cb_fun, txs)
        cb = hd(blk.txs)
        pool = pool ++ [{cb.txid, 0, 5_000_000_000}]
        {[blk | acc], blk.header, pool}
      end)

    Enum.reverse(blocks_rev)
  end

  defp inspect_store(chain_dir, params) do
    {:ok, kv} = KV.open(Path.join(chain_dir, "index"), mode: :canonical)

    a =
      Archive.open(kv, Path.join(chain_dir, "archive"), nil, params.genesis,
        segwit_height: params.segwit_height
      )

    try do
      tip = Archive.tip(a)
      utxo = Archive.utxo_digest(a)
      effects = Seed.effects_digest(a, 0, tip.height)

      dump_cf = fn cf ->
        KV.fold_prefix(kv, cf, <<>>, [], fn row, acc -> [row | acc] end)
        |> Enum.sort()
      end

      blocks_by_id =
        dump_cf.(:blocks)
        |> Map.new(fn {<<id::32>>, v} -> {id, :erlang.binary_to_term(v)} end)

      %{
        tip: tip,
        utxo: utxo,
        effects: effects,
        txindex: dump_cf.(:txindex),
        spends: dump_cf.(:spends),
        blocks_by_id: blocks_by_id,
        provenance: Provenance.load(kv)
      }
    after
      Archive.close(a)
      KV.close(kv)
    end
  end

  test "live P2P BulkIBD (1..120) + seamless Exnode.Node P2P handover (121..130) matches seeder 100%",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, _cbs} = SpendChain.build(p.genesis.header, 130)
    ms_block = Enum.at(blocks, 119)
    tip130 = List.last(blocks)

    seeder_data = Path.join(dir, "seeder")
    {seeder_name, seeder_port} = start_seeder(seeder_data, :regtest, blocks)

    client_data = Path.join(dir, "client")
    client_chain_dir = Path.join(client_data, "regtest")
    status_file = Path.join(dir, "bulk_status.json")

    try do
      assert BulkP2P.eligible?(client_chain_dir)

      {:ok, stats} =
        BulkP2P.sync(
          client_chain_dir,
          p,
          %{height: 120, hash: ms_block.header.hash},
          name: :"BulkClientP2P_#{System.unique_integer([:positive])}",
          connect: [{"127.0.0.1", seeder_port}],
          buckets: 16,
          spend_ranges: 8,
          undo_buckets: 8,
          status_file: status_file,
          status_interval: 5_000,
          timeout_ms: 20_000
        )

      assert stats.blocks == 120
      assert stats.inputs > 0
      assert Guard.inspect_lock(client_chain_dir) == :clean
      assert Snapshot.latest_valid(client_chain_dir) != nil
      refute BulkP2P.eligible?(client_chain_dir)

      # Headers 121..130, synced during the bulk phase, are carried over: a node
      # with no peers starts with its best header at 130, not at the milestone.
      offline_name = :"BulkHeadersCarry_#{System.unique_integer([:positive])}"

      {:ok, _sup} =
        Node.start_link(
          name: offline_name,
          chain: :regtest,
          datadir: client_data,
          connect: [],
          assume_valid: "0"
        )

      try do
        on = Node.names(offline_name)
        assert State.tip(on.chain_state).hash == ms_block.header.hash
        assert Headers.best_header(on.headers).hash == tip130.header.hash
      after
        Node.stop(offline_name)
      end

      # Hand over directly to a real Exnode.Node connecting to the same seeder for 121..130
      client_name = :"BulkHandoverP2P_#{System.unique_integer([:positive])}"

      {:ok, _sup} =
        Node.start_link(
          name: client_name,
          chain: :regtest,
          datadir: client_data,
          connect: [{"127.0.0.1", seeder_port}],
          assume_valid: "0"
        )

      cn = Node.names(client_name)

      try do
        assert State.tip(cn.chain_state).height == 120
        assert State.tip(cn.chain_state).hash == ms_block.header.hash

        wait_until(fn -> State.tip(cn.chain_state).hash == tip130.header.hash end, 20_000)
        :ok = State.commit_now(cn.chain_state)

        prov = State.provenance(cn.chain_state)
        assert prov.milestone_blocks == 120
        assert prov.full_blocks == 10
        assert prov.max_assumed_height == 120
      after
        Node.stop(client_name)
      end
    after
      Node.stop(seeder_name)
    end

    seeder_store = inspect_store(Path.join(seeder_data, "regtest"), p)
    client_store = inspect_store(client_chain_dir, p)

    assert client_store.tip == seeder_store.tip
    assert client_store.utxo == seeder_store.utxo
    assert client_store.effects == seeder_store.effects
    assert client_store.txindex == seeder_store.txindex
    assert client_store.spends == seeder_store.spends
  end

  test "a Receiver crash in Phase 1 fails sync/4 instead of hanging", %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    chain_dir = Path.join([dir, "client", "regtest"])
    run_name = :"BulkCrashP2P_#{System.unique_integer([:positive])}"
    cn = Node.names(run_name)

    # No peer listens on port 1: Phase 1 waits for headers until the Receiver dies.
    task =
      Task.async(fn ->
        BulkP2P.sync(chain_dir, p, %{height: 10, hash: :binary.copy(<<0x55>>, 32)},
          name: run_name,
          connect: [{"127.0.0.1", 1}],
          timeout_ms: 60_000
        )
      end)

    # Connman is the last child: the Receiver is past its init by then.
    wait_until(fn -> is_pid(Process.whereis(cn.connman)) end, 10_000)
    lock_path = Guard.os_lock_path(chain_dir)
    assert {:error, :busy} == FileLock.try_lock(lock_path)
    assert lock_helpers(lock_path) != []
    Process.exit(Process.whereis(cn.chain_state), :kill)

    assert {:error, {:receiver_exited, reason}} = Task.await(task, 10_000)
    assert reason in [:killed, :noproc]
    assert BulkIBD.incomplete?(chain_dir)

    # The killed Receiver ran no cleanup.
    assert {:ok, lock} = FileLock.lock_with_retry(lock_path)
    FileLock.unlock(lock)
    assert lock_helpers(lock_path) == []
  end

  defp lock_helpers(lock_path) do
    {out, 0} = System.cmd("ps", ["-A", "-ww", "-o", "args"])
    out |> String.split("\n") |> Enum.filter(&String.contains?(&1, lock_path))
  end

  test "live P2P SegWit BulkIBD with skip_witness: true uses MSG_BLOCK <= M-prune_keep and hands over for M+1..tip",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    blocks = build_segwit_chain(p.genesis.header, 120)
    ms_block = Enum.at(blocks, 109)
    tip120 = List.last(blocks)

    seeder_data = Path.join(dir, "sw_seeder")
    {seeder_name, seeder_port} = start_seeder(seeder_data, :regtest, blocks)

    client_data = Path.join(dir, "sw_client")
    client_chain_dir = Path.join(client_data, "regtest")

    try do
      {:ok, stats} =
        BulkP2P.sync(
          client_chain_dir,
          p,
          %{height: 110, hash: ms_block.header.hash},
          name: :"BulkSegWitP2P_#{System.unique_integer([:positive])}",
          connect: [{"127.0.0.1", seeder_port}],
          skip_witness: true,
          prune_keep: 5,
          buckets: 16,
          spend_ranges: 8,
          undo_buckets: 8,
          timeout_ms: 20_000
        )

      assert stats.blocks == 110
      assert stats.inputs > 0
      assert Guard.inspect_lock(client_chain_dir) == :clean

      mid = inspect_store(client_chain_dir, p)
      assert mid.tip.height == 110

      # Blocks 1..105 downloaded via MSG_BLOCK (witness_omitted: true); 106..110 retained full witnesses
      for h <- 1..105 do
        assert Map.get(mid.blocks_by_id[h], :witness_omitted) == true
      end

      for h <- 106..110 do
        refute Map.get(mid.blocks_by_id[h], :witness_omitted, false)
        assert Map.has_key?(mid.blocks_by_id[h], :wseg)
      end

      assert mid.provenance.milestone_blocks == 110
      assert mid.provenance.witness_omitted_blocks == 105

      # Hand over to real Exnode.Node for full SegWit script validation of 111..120 over live P2P
      client_name = :"BulkSegWitHandover_#{System.unique_integer([:positive])}"

      {:ok, _sup} =
        Node.start_link(
          name: client_name,
          chain: :regtest,
          datadir: client_data,
          connect: [{"127.0.0.1", seeder_port}],
          prune_witness: true,
          assume_valid: "0"
        )

      cn = Node.names(client_name)

      try do
        wait_until(fn -> State.tip(cn.chain_state).hash == tip120.header.hash end, 20_000)
        :ok = State.commit_now(cn.chain_state)
      after
        Node.stop(client_name)
      end
    after
      Node.stop(seeder_name)
    end

    seeder_store = inspect_store(Path.join(seeder_data, "regtest"), p)
    client_store = inspect_store(client_chain_dir, p)

    assert client_store.tip == seeder_store.tip
    assert client_store.utxo == seeder_store.utxo
    assert client_store.txindex == seeder_store.txindex
    assert client_store.spends == seeder_store.spends
  end

  test "BulkIBD.P2P forwards :asmap to AddrMan and Connman", %{tmp_dir: dir} do
    asmap_path = Path.expand("../../vendor/bitcoin/src/test/data/asmap.raw", __DIR__)
    {:ok, asmap} = Exnode.P2P.ASMap.load(asmap_path)
    p = ChainParams.get(:regtest)
    {blocks, _cbs} = SpendChain.build(p.genesis.header, 2)
    ms_block = List.last(blocks)

    run_name = :"BulkAsmapP2P_#{System.unique_integer([:positive])}"
    n = Node.names(run_name)
    client_chain_dir = Path.join(dir, "regtest")

    task =
      Task.async(fn ->
        BulkP2P.sync(
          client_chain_dir,
          p,
          %{height: 2, hash: ms_block.header.hash},
          name: run_name,
          connect: [],
          asmap: asmap,
          timeout_ms: 5_000
        )
      end)

    try do
      wait_until(fn ->
        Process.whereis(n.addrman) != nil and Process.whereis(n.connman) != nil
      end)

      assert :sys.get_state(n.addrman).asmap == asmap
      assert :sys.get_state(n.connman).asmap == asmap
    after
      Task.shutdown(task, :brutal_kill)
    end
  end
end
