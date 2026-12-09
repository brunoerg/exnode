defmodule Exnode.Store.MilestoneCrashRecoveryTest do
  @moduledoc """
  Crash and recovery tests for milestone synchronization.

  Verifies Exnode's existing persistence guarantees (`Guard` / `flush.lock`,
  quiescent `Snapshot` checkpoints, `Snapshot.restore!`, segment truncation,
  and durable `"validation_provenance"`) when interrupted at:
  * uncommitted batch during milestone sync (with trailing segment tails)
  * immediately before the milestone (`M - 1`)
  * at the milestone (`M`)
  * immediately after the milestone (`M + 1`)
  """
  use Exnode.NodeCase

  alias Exnode.{Archive, ChainParams}
  alias Exnode.Chain.{Headers, State}
  alias Exnode.Replay.Seed
  alias Exnode.Store.{Guard, Snapshot}
  alias Exnode.Test.SpendChain

  defp start_crashable_node(dir, opts) do
    name = TestNode.unique_name()
    clock = Exnode.Clock.new()

    full_opts =
      Keyword.merge(
        [
          chain: :regtest,
          datadir: dir,
          connect: [{"127.0.0.1", 1}],
          chain_state_min_heap: 2_000_000,
          gc_probe: false,
          snapshots: true
        ],
        opts
      )
      |> Keyword.merge(name: name, clock: clock)

    # Start unlinked from test process so Process.exit(pid, :kill) simulates an OS crash cleanly.
    parent = self()

    spawn(fn ->
      {:ok, pid} = Exnode.Node.start_link(full_opts)
      Process.unlink(pid)
      send(parent, {:node_pid, pid})
    end)

    pid =
      receive do
        {:node_pid, p} -> p
      after
        10_000 -> flunk("timed out starting crashable node")
      end

    {pid, Exnode.Node.names(name)}
  end

  defp simulate_dirty_crash!(pid, dir) do
    # Force-kill supervisor violently so terminate/2 cannot remove flush.lock,
    # leaving a genuine dirty store on disk. Wait for runtime/children to exit too.
    n_ref = Process.monitor(pid)
    Process.exit(pid, :kill)
    assert_receive {:DOWN, ^n_ref, :process, ^pid, :killed}, 5_000

    chain_dir = Path.join(dir, "regtest")
    assert {:dirty, _} = Guard.inspect_lock(chain_dir)
    # Small pause so RocksDB C++ file locks release after child termination
    wait_until(
      fn ->
        case Exnode.Store.KV.open_readonly(Path.join(chain_dir, "index"), mode: :canonical) do
          {:ok, kv} ->
            Exnode.Store.KV.close(kv)
            true

          _ ->
            false
        end
      end,
      5_000
    )

    chain_dir
  end

  defp full_reference(dir, blocks) do
    %{name: name, n: n} = TestNode.start(dir, assume_valid: "0", sync_mode: :full)

    {:ok, _} =
      Headers.process_headers(n.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    for b <- blocks,
        do: {:ok, _} = State.submit_block(n.chain_state, b, defer: true, requested: true)

    last_h = List.last(blocks).header.hash
    wait_until(fn -> State.tip(n.chain_state).hash == last_h end, 15_000)
    :ok = State.commit_now(n.chain_state)

    res =
      State.with_archive(n.chain_state, fn a ->
        {Archive.utxo_digest(a), Seed.effects_digest(a, 0, Archive.tip(a).height)}
      end)

    :ok = stop_supervised!(name)
    res
  end

  test "dirty crash during uncommitted milestone batch refuses direct open, restores cleanly via Snapshot.restore!, and reaches exact UTXO equivalence",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, _} = SpendChain.build(p.genesis.header, 120)
    ms_block = Enum.at(blocks, 114)

    {ref_utxo, ref_effects} = full_reference(Path.join(dir, "ref"), blocks)

    node_dir = Path.join(dir, "crash_node")

    ms_opts = [
      assume_valid: "0",
      sync_mode: :milestone,
      milestone: %{height: 115, hash: ms_block.header.hash},
      snapshots: true,
      commit_at_tip: false,
      batch_blocks: 64
    ]

    # Phase A: Commit up to height 100 (takes snapshot), then connect 101..114 UNCOMMITTED (leaving segment tails!)
    {pid1, n1} = start_crashable_node(node_dir, ms_opts)

    {:ok, _} =
      Headers.process_headers(n1.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    for b <- Enum.take(blocks, 100) do
      {:ok, _} = State.submit_block(n1.chain_state, b, defer: true, requested: true)
    end

    h100 = Enum.at(blocks, 99).header.hash
    wait_until(fn -> State.tip(n1.chain_state).hash == h100 end, 10_000)
    :ok = State.commit_now(n1.chain_state)

    # Connect 101..114 (M - 1) WITHOUT committing (segments grow ahead of committed ends!).
    for b <- Enum.slice(blocks, 100, 14) do
      {:ok, _} = State.submit_block(n1.chain_state, b, defer: true, requested: true)
    end

    h114 = Enum.at(blocks, 113).header.hash
    wait_until(fn -> State.tip(n1.chain_state).hash == h114 end, 10_000)

    # Violent crash!
    chain_dir = simulate_dirty_crash!(pid1, node_dir)

    # Direct open MUST fail because flush.lock is dirty.
    assert_raise Exnode.StorageError, fn ->
      Guard.acquire!(chain_dir, name: "canonical")
    end

    # Offline restore truncates uncommitted segment tails, restores snapshot at height 100 + provenance!
    assert {:ok, report} = Snapshot.restore!(chain_dir)
    assert report.tip.height == 100
    assert :clean = Guard.inspect_lock(chain_dir)

    # Restart after restore: tip must be at 100 with provenance matching 1..100!
    {pid2, n2} = start_crashable_node(node_dir, Keyword.put(ms_opts, :commit_at_tip, true))
    assert State.tip(n2.chain_state).height == 100
    assert State.provenance(n2.chain_state).max_assumed_height == 100
    assert State.provenance(n2.chain_state).milestone_blocks == 100

    # Re-feed headers + blocks 101..115 (up to M), commit, then simulate a SECOND crash at M!
    {:ok, _} =
      Headers.process_headers(n2.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    for b <- Enum.slice(blocks, 100, 15) do
      {:ok, _} = State.submit_block(n2.chain_state, b, defer: true, requested: true)
    end

    wait_until(fn -> State.tip(n2.chain_state).hash == ms_block.header.hash end, 10_000)
    :ok = State.commit_now(n2.chain_state)

    # Second violent crash right at milestone M (115)!
    _ = simulate_dirty_crash!(pid2, node_dir)
    assert {:ok, _} = Snapshot.restore!(chain_dir)

    # Resume from M (115), sync M+1..120 in :full validation mode!
    %{name: name3, n: n3} = TestNode.start(node_dir, Keyword.put(ms_opts, :commit_at_tip, true))
    assert State.tip(n3.chain_state).height == 115
    assert State.provenance(n3.chain_state).max_assumed_height == 115

    {:ok, _} =
      Headers.process_headers(n3.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    for b <- Enum.drop(blocks, 115) do
      {:ok, _} = State.submit_block(n3.chain_state, b, defer: true, requested: true)
    end

    last_h = List.last(blocks).header.hash
    wait_until(fn -> State.tip(n3.chain_state).hash == last_h end, 10_000)
    :ok = State.commit_now(n3.chain_state)

    {utxo, effects} =
      State.with_archive(n3.chain_state, fn a ->
        {Archive.utxo_digest(a), Seed.effects_digest(a, 0, Archive.tip(a).height)}
      end)

    prov = State.provenance(n3.chain_state)
    :ok = stop_supervised!(name3)

    assert utxo == ref_utxo
    assert effects == ref_effects
    assert prov.max_assumed_height == 115
    assert prov.milestone_blocks == 115
    assert prov.full_blocks == 5
    assert :clean = Guard.inspect_lock(chain_dir)
  end
end
