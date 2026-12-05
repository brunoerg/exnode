defmodule Exnode.P2P.MilestoneSkipWitnessTest do
  @moduledoc """
  End-to-end P2P, archive, serving, adversarial, and crash-recovery tests for
  opt-in `--sync-mode milestone --prune-witness --milestone-skip-witness`
  (`MSG_BLOCK` stripped-witness historical download).
  """
  use Exnode.NodeCase

  alias Exnode.{Archive, ChainParams}
  alias Exnode.Chain.{Headers, State}
  alias Exnode.Codec.Block
  alias Exnode.Index.{BlockFilter, Scripthash}
  alias Exnode.P2P.{Frame, Message}
  alias Exnode.Replay.Seed
  alias Exnode.Store.{Guard, Snapshot}
  alias Exnode.Test.BlockBuilder, as: BB
  alias Exnode.Test.SpendChain

  defp strip_block_raw(%Block{} = b) do
    IO.iodata_to_binary(Block.encode(b, witness: false))
  end

  defp strip_block(%Block{} = b) do
    {:ok, stripped} = Block.decode_exact(strip_block_raw(b))
    stripped
  end

  # Serves `blocks` over a real TCP FakePeer, preserving leftover TCP buffer
  # across frames, recording every `getdata` item `{height, witness?}`, and
  # honoring `witness: false` by sending stripped `MSG_BLOCK` payloads.
  defp serve_peer_loop(sock, buf, magic, by_hash, height_by_hash, parent) do
    case Frame.decode(magic, buf) do
      {:ok, "getdata", payload, rest} ->
        {:ok, {:getdata, items}} = Message.decode("getdata", payload)

        for %{type: :block, witness: wit?, hash: h} <- items do
          height = Map.fetch!(height_by_hash, h)
          send(parent, {:getdata_seen, height, wit?})
          blk = Map.fetch!(by_hash, h)
          raw = if wit?, do: blk.raw, else: strip_block_raw(blk)
          :ok = FakePeer.send_msgs(sock, {:block, raw})
        end

        serve_peer_loop(sock, rest, magic, by_hash, height_by_hash, parent)

      {:ok, "ping", payload, rest} ->
        {:ok, {:ping, nonce}} = Message.decode("ping", payload)
        :ok = FakePeer.send_msgs(sock, {:pong, nonce})
        serve_peer_loop(sock, rest, magic, by_hash, height_by_hash, parent)

      {:ok, _cmd, _payload, rest} ->
        serve_peer_loop(sock, rest, magic, by_hash, height_by_hash, parent)

      _ ->
        case :gen_tcp.recv(sock, 0, 5_000) do
          {:ok, data} ->
            serve_peer_loop(sock, buf <> data, magic, by_hash, height_by_hash, parent)

          _ ->
            :ok
        end
    end
  end

  defp collect_getdata(acc \\ %{}) do
    receive do
      {:getdata_seen, h, wit?} -> collect_getdata(Map.put(acc, h, wit?))
    after
      0 -> acc
    end
  end

  test "requests MSG_BLOCK for heights <= M - keep, MSG_WITNESS_BLOCK after, and matches full UTXO and derived indexes",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    # SpendChain puts SegWit spend transactions starting at height 111.
    # With M=125 and prune_keep=10 => cutoff=115:
    #   1..115  -> MSG_BLOCK (includes SegWit spend blocks 111..115!)
    #   116..125 -> MSG_WITNESS_BLOCK (last 10 blocks before milestone)
    #   126..130 -> MSG_WITNESS_BLOCK (post-milestone full validation)
    {blocks, _} = SpendChain.build(p.genesis.header, 130)
    ms_block = Enum.at(blocks, 124)
    last_block = List.last(blocks)
    last_h = last_block.header.hash

    # 1. Reference full sync with derived indexes
    %{name: full_name, n: full_n} =
      TestNode.start(Path.join(dir, "full"),
        assume_valid: "0",
        sync_mode: :full,
        block_filter_index: true,
        index_scripthash: true
      )

    {:ok, _} =
      Headers.process_headers(full_n.headers, Enum.map(blocks, & &1.header),
        min_pow_checked: true
      )

    for b <- blocks,
        do: {:ok, _} = State.submit_block(full_n.chain_state, b, defer: true, requested: true)

    wait_until(fn -> State.tip(full_n.chain_state).hash == last_h end, 15_000)
    :ok = State.commit_now(full_n.chain_state)
    wait_until(fn -> BlockFilter.tip(full_n.filter_index) == {130, last_h} end, 10_000)
    wait_until(fn -> Scripthash.tip(full_n.scripthash_index) == {130, last_h} end, 10_000)

    full_utxo = State.with_archive(full_n.chain_state, &Archive.utxo_digest/1)

    full_filters =
      for b <- Enum.drop(blocks, 109), do: BlockFilter.get(full_n.filter_index, b.header.hash)

    full_sh_id = Seed.index_identity(Exnode.Node.Runtime.scripthash_kv(full_name), rows: true)

    full_wit_size =
      Path.wildcard(Path.join([dir, "full", "regtest", "archive", "witness", "*.seg"]))
      |> Enum.reduce(0, &(File.stat!(&1).size + &2))

    stop_supervised!(full_name)

    # 2. Milestone + --prune-witness + --milestone-skip-witness (M=125, keep=10 => cutoff=115)
    %{name: ms_name, n: ms_n} =
      TestNode.start(Path.join(dir, "ms_skip"),
        assume_valid: "0",
        sync_mode: :milestone,
        milestone: %{height: 125, hash: ms_block.header.hash},
        prune_witness: true,
        prune_keep: 10,
        milestone_skip_witness: true,
        block_filter_index: true,
        index_scripthash: true
      )

    by_hash = Map.new(blocks, &{&1.header.hash, &1})
    height_by_hash = blocks |> Enum.with_index(1) |> Map.new(fn {b, h} -> {b.header.hash, h} end)

    # Connect outbound FakePeer (with block_download wired!) and announce headers 1..130 so BlockDownload drives getdata!
    {_peer_pid, sock} = FakePeer.connect_from(ms_n, node: [block_download: ms_n.block_download])
    FakePeer.recv(sock, ["verack"], 1)

    parent = self()

    server =
      spawn_link(fn -> serve_peer_loop(sock, <<>>, p.magic, by_hash, height_by_hash, parent) end)

    :ok = FakePeer.send_msgs(sock, {:headers, Enum.map(blocks, & &1.header)})

    wait_until(fn -> State.tip(ms_n.chain_state).hash == last_h end, 20_000)
    :ok = State.commit_now(ms_n.chain_state)
    wait_until(fn -> BlockFilter.tip(ms_n.filter_index) == {130, last_h} end, 10_000)
    wait_until(fn -> Scripthash.tip(ms_n.scripthash_index) == {130, last_h} end, 10_000)

    Process.unlink(server)
    Process.exit(server, :kill)

    # Verify wire getdata flags: 1..115 requested with witness: false (MSG_BLOCK),
    # 116..130 requested with witness: true (MSG_WITNESS_BLOCK)!
    seen = collect_getdata()
    assert map_size(seen) == 130

    for h <- 1..115 do
      assert Map.fetch!(seen, h) == false, "expected MSG_BLOCK (witness: false) at height #{h}"
    end

    for h <- 116..130 do
      assert Map.fetch!(seen, h) == true,
             "expected MSG_WITNESS_BLOCK (witness: true) at height #{h}"
    end

    # Verify UTXO set and derived indexes match full validation 100% identically!
    ms_utxo = State.with_archive(ms_n.chain_state, &Archive.utxo_digest/1)
    assert ms_utxo == full_utxo

    ms_filters =
      for b <- Enum.drop(blocks, 109), do: BlockFilter.get(ms_n.filter_index, b.header.hash)

    assert ms_filters == full_filters

    ms_sh_id = Seed.index_identity(Exnode.Node.Runtime.scripthash_kv(ms_name), rows: true)
    assert ms_sh_id == full_sh_id

    # Verify archive witness omission and retention invariants
    State.with_archive(ms_n.chain_state, fn a ->
      # Height 112 (SegWit spend block <= 115): witnesses omitted!
      id112 = Archive.id_at(a, 112)
      assert Archive.witness_pruned?(a, id112)
      assert Archive.read_block(a, id112) == {:error, :witness_pruned}
      assert {:error, :witness_pruned} = Archive.read_tx_strict(a, id112, 1)
      assert {:ok, %Block{}} = Archive.read_block_txs(a, id112)
      assert {:ok, _facts} = Archive.read_index_facts(a, id112)

      # Height 120 (within last 10 blocks before milestone): witnesses intact!
      id120 = Archive.id_at(a, 120)
      refute Archive.witness_pruned?(a, id120)
      assert Archive.read_block(a, id120) == Enum.at(blocks, 119).raw
      assert {:ok, _tx, _rec} = Archive.read_tx_strict(a, id120, 1)

      # Height 127 (post-milestone full validation): witnesses intact!
      id127 = Archive.id_at(a, 127)
      refute Archive.witness_pruned?(a, id127)
      assert Archive.read_block(a, id127) == Enum.at(blocks, 126).raw
    end)

    # Witness segment on disk must be strictly smaller (zero bytes written for 1..115!)
    ms_wit_size =
      Path.wildcard(Path.join([dir, "ms_skip", "regtest", "archive", "witness", "*.seg"]))
      |> Enum.reduce(0, &(File.stat!(&1).size + &2))

    assert ms_wit_size < full_wit_size

    # Verify Provenance records omitted vs retained ranges explicitly
    prov = State.provenance(ms_n.chain_state)
    assert prov.milestone_blocks == 125
    assert prov.witness_omitted_blocks == 115
    assert prov.full_blocks == 5
    assert length(prov.assumed_ranges) == 2

    assert Enum.at(prov.assumed_ranges, 0) |> Map.take([:from, :to, :witness_omitted]) == %{
             from: 1,
             to: 115,
             witness_omitted: true
           }

    assert Enum.at(prov.assumed_ranges, 1) |> Map.take([:from, :to, :witness_omitted]) == %{
             from: 116,
             to: 125,
             witness_omitted: false
           }

    assert Exnode.Chain.Provenance.warning(prov) =~
             "115 with witness downloads skipped via MSG_BLOCK"

    # Verify P2P serving: omitted block 112 returns :notfound, retained block 123 serves full block!
    {_client, csock} = FakePeer.connect_from(ms_n)
    FakePeer.recv(csock, ["verack"], 1)
    h112 = Enum.at(blocks, 111).header.hash
    h123 = Enum.at(blocks, 122).header.hash

    :ok =
      FakePeer.send_msgs(
        csock,
        {:getdata,
         [%{type: :block, witness: true, hash: h112}, %{type: :block, witness: true, hash: h123}]}
      )

    [{"notfound", nf_pl}, {"block", served123}] =
      FakePeer.recv(csock, ["notfound", "block"], 2)

    assert {:ok, {:notfound, [%{hash: ^h112}]}} = Message.decode("notfound", nf_pl)
    assert served123 == Enum.at(blocks, 122).raw
    stop_supervised!(ms_name)
  end

  test "adversarial checks: rejects tampered tx in MSG_BLOCK, tampered witness if present, stripped block in retention window, and shadow conflict",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    # SpendChain has SegWit spends at heights >= 111.
    # M=125, keep=10 => cutoff = 115 (1..115 skip witness; 116..125 require witness).
    {blocks, _} = SpendChain.build(p.genesis.header, 125)
    ms_block = Enum.at(blocks, 124)

    # Incompatible with --shadow
    assert_raise ArgumentError, ~r/cannot be combined with shadow/, fn ->
      Exnode.Node.init(
        chain: :regtest,
        datadir: Path.join(dir, "bad_shadow"),
        sync_mode: :milestone,
        milestone: %{height: 125, hash: ms_block.header.hash},
        prune_witness: true,
        milestone_skip_witness: true,
        shadow: true
      )
    end

    %{n: n} =
      TestNode.start(Path.join(dir, "adv"),
        assume_valid: "0",
        sync_mode: :milestone,
        milestone: %{height: 125, hash: ms_block.header.hash},
        prune_witness: true,
        prune_keep: 10,
        milestone_skip_witness: true
      )

    {:ok, _} =
      Headers.process_headers(n.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    # Sync 1..111 stripped
    for b <- Enum.take(blocks, 111) do
      {:ok, _} = State.submit_block(n.chain_state, strip_block(b), defer: true, requested: true)
    end

    b111 = Enum.at(blocks, 110)
    b112 = Enum.at(blocks, 111)
    wait_until(fn -> State.tip(n.chain_state).hash == b111.header.hash end, 10_000)

    # Attack 1: Tampered tx inside stripped MSG_BLOCK at eligible SegWit height 112 -> rejected!
    [cb, tx1] = b112.txs
    bad_tx = BB.finalize(%{tx1 | locktime: 999})
    bad_stripped_raw = strip_block_raw(%{b112 | txs: [cb, bad_tx]})
    {pid1, sock1} = FakePeer.connect_from(n)
    FakePeer.recv(sock1, ["verack"], 1)
    ref1 = Process.monitor(pid1)
    :ok = FakePeer.send_msgs(sock1, {:block, bad_stripped_raw})
    assert_receive {:DOWN, ^ref1, _, _, {:shutdown, {:misbehaving, "mutated block"}}}, 5_000

    # Attack 2: Full witness block with TAMPERED witness at eligible SegWit height 112 -> STILL rejected!
    [in0 | rest_ins] = tx1.inputs
    bad_wit_tx = BB.finalize(%{tx1 | inputs: [%{in0 | witness: [<<0x99>>]} | rest_ins]})
    bad_wit_raw = IO.iodata_to_binary(Block.encode(%{b112 | txs: [cb, bad_wit_tx]}))
    {pid2, sock2} = FakePeer.connect_from(n)
    FakePeer.recv(sock2, ["verack"], 1)
    ref2 = Process.monitor(pid2)
    :ok = FakePeer.send_msgs(sock2, {:block, bad_wit_raw})
    assert_receive {:DOWN, ^ref2, _, _, {:shutdown, {:misbehaving, "mutated block"}}}, 5_000

    # Sync 112..115 stripped cleanly
    for b <- Enum.slice(blocks, 111, 4) do
      {:ok, _} = State.submit_block(n.chain_state, strip_block(b), defer: true, requested: true)
    end

    b115 = Enum.at(blocks, 114)
    b116 = Enum.at(blocks, 115)
    wait_until(fn -> State.tip(n.chain_state).hash == b115.header.hash end, 10_000)

    # Attack 3: Stripped MSG_BLOCK sent for retention-window SegWit height 116 (> cutoff 115) -> rejected!
    {pid3, sock3} = FakePeer.connect_from(n)
    FakePeer.recv(sock3, ["verack"], 1)
    ref3 = Process.monitor(pid3)
    :ok = FakePeer.send_msgs(sock3, {:block, strip_block_raw(b116)})
    assert_receive {:DOWN, ^ref3, _, _, {:shutdown, {:misbehaving, "mutated block"}}}, 5_000
    assert State.tip(n.chain_state).hash == b115.header.hash
  end

  test "dirty crash during uncommitted witness-omitted milestone batch restores cleanly via Snapshot.restore!",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, _} = SpendChain.build(p.genesis.header, 125)
    ms_block = Enum.at(blocks, 119)
    last_block = List.last(blocks)

    # Reference full UTXO digest
    %{name: ref_name, n: ref_n} =
      TestNode.start(Path.join(dir, "ref"), assume_valid: "0", sync_mode: :full)

    {:ok, _} =
      Headers.process_headers(ref_n.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    for b <- blocks,
        do: {:ok, _} = State.submit_block(ref_n.chain_state, b, defer: true, requested: true)

    wait_until(fn -> State.tip(ref_n.chain_state).hash == last_block.header.hash end, 15_000)
    :ok = State.commit_now(ref_n.chain_state)
    ref_utxo = State.with_archive(ref_n.chain_state, &Archive.utxo_digest/1)
    stop_supervised!(ref_name)

    # Run skip-witness milestone node with snapshots enabled (M=120, keep=5 => cutoff=115)
    crash_dir = Path.join(dir, "crash")
    chain_dir = Path.join(crash_dir, "regtest")

    node_opts = [
      assume_valid: "0",
      sync_mode: :milestone,
      milestone: %{height: 120, hash: ms_block.header.hash},
      prune_witness: true,
      prune_keep: 5,
      milestone_skip_witness: true,
      snapshots: true,
      batch_blocks: 20,
      commit_at_tip: false
    ]

    %{name: name1, n: n1} = TestNode.start(crash_dir, node_opts)

    {:ok, _} =
      Headers.process_headers(n1.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    # Commit clean snapshot at height 112 (includes SegWit witness-omitted blocks 111..112!)
    for b <- Enum.take(blocks, 112) do
      {:ok, _} = State.submit_block(n1.chain_state, strip_block(b), defer: true, requested: true)
    end

    wait_until(fn -> State.tip(n1.chain_state).height == 112 end, 10_000)
    :ok = State.commit_now(n1.chain_state)

    # Stage uncommitted witness-omitted batch 113..115, then violently kill Chain.State
    for b <- Enum.slice(blocks, 112, 3) do
      {:ok, _} = State.submit_block(n1.chain_state, strip_block(b), defer: true, requested: true)
    end

    wait_until(fn -> State.tip(n1.chain_state).height == 115 end, 10_000)
    cs_pid = Process.whereis(n1.chain_state)
    sup_pid = Process.whereis(name1)
    Process.exit(cs_pid, :kill)
    Process.exit(sup_pid, :kill)
    wait_until(fn -> Process.whereis(n1.chain_state) == nil end, 5_000)
    assert File.exists?(Path.join(chain_dir, "flush.lock"))

    # Guard must refuse dirty store; Snapshot.restore! must restore cleanly to height 112
    assert_raise Exnode.StorageError, ~r/dirty|flush\.lock/i, fn ->
      Guard.acquire!(chain_dir)
    end

    assert {:ok, restored} = Snapshot.restore!(chain_dir)
    assert restored.tip.height == 112

    # Resume and finish syncing 113..125 (113..115 stripped, 116..125 full-witness)
    %{name: name2, n: n2} =
      TestNode.start(crash_dir, Keyword.put(node_opts, :commit_at_tip, true))

    {:ok, _} =
      Headers.process_headers(n2.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    for {b, h} <- Enum.with_index(Enum.drop(blocks, 112), 113) do
      blk = if h <= 115, do: strip_block(b), else: b
      {:ok, _} = State.submit_block(n2.chain_state, blk, defer: true, requested: true)
    end

    wait_until(fn -> State.tip(n2.chain_state).hash == last_block.header.hash end, 15_000)
    :ok = State.commit_now(n2.chain_state)

    resumed_utxo = State.with_archive(n2.chain_state, &Archive.utxo_digest/1)
    assert resumed_utxo == ref_utxo

    prov = State.provenance(n2.chain_state)
    assert prov.milestone_blocks == 120
    assert prov.witness_omitted_blocks == 115
    assert prov.full_blocks == 5
    stop_supervised!(name2)
  end
end
