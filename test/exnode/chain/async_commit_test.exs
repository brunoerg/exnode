defmodule Exnode.Chain.AsyncCommitTest do
  use Exnode.NodeCase

  alias Exnode.{Archive, ChainParams}
  alias Exnode.Chain.{Headers, State}
  alias Exnode.Node.Runtime
  alias Exnode.Replay.Seed
  alias Exnode.Store.{FileLock, Guard, KV, Snapshot}
  alias Exnode.Test.{Fifo, SpendChain}

  test "pipelined depth-1 async commits match synchronous commits byte-for-byte across milestone and M+1 transition",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, _} = SpendChain.build(p.genesis.header, 125)
    ms_block = Enum.at(blocks, 114)
    last_h = List.last(blocks).header.hash

    run = fn sub, async? ->
      %{name: name, n: n} =
        TestNode.start(Path.join(dir, sub),
          assume_valid: "0",
          sync_mode: :milestone,
          milestone: %{height: 115, hash: ms_block.header.hash},
          batch_blocks: 5,
          snapshots: true,
          snapshot_every_commits: 3,
          async_commit: async?,
          cache_bytes: 32 * 1024 * 1024
        )

      {:ok, _} =
        Headers.process_headers(n.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

      for {b, h} <- Enum.with_index(blocks, 1) do
        pre = Archive.pre_encode_block(b, witness_omitted: false)

        if h <= 115 do
          {:ok, :stored} =
            State.submit_raw_block(n.chain_state, b.header, b.raw,
              authenticated: {:ok, true},
              pre: pre,
              requested: true
            )
        else
          {:ok, :stored} =
            State.submit_raw_block(n.chain_state, b.header, b.raw,
              checked: :ok,
              pre: pre,
              requested: true
            )
        end
      end

      wait_until(fn -> State.tip(n.chain_state).hash == last_h end, 15_000)
      :ok = State.commit_now(n.chain_state)

      snap =
        State.with_archive(n.chain_state, fn a ->
          %{
            tip: Archive.tip(a),
            utxo: Archive.utxo_digest(a),
            effects: Seed.effects_digest(a, 0, Archive.tip(a).height),
            spends: KV.fold_prefix(a.kv, :spends, "", [], &[&1 | &2]) |> Enum.sort(),
            txindex: KV.fold_prefix(a.kv, :txindex, "", [], &[&1 | &2]) |> Enum.sort()
          }
        end)

      ws = State.work_stats(n.chain_state)
      :ok = stop_supervised!(name)
      {snap, ws}
    end

    {sync_snap, _} = run.("sync", false)
    {async_snap, async_ws} = run.("async", true)

    assert async_snap == sync_snap
    # 125 blocks with batch_blocks: 5 => >= 24 commits + multiple off-writer snapshots!
    assert async_ws.chain_state.commits >= 20
    assert async_ws.chain_state.snapshots >= 5
  end

  @tag :capture_log
  test "a killed node keeps store.lock while its flush worker still writes", %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, _} = SpendChain.build(p.genesis.header, 8)

    %{name: name, n: n} =
      TestNode.start(dir,
        assume_valid: "0",
        batch_blocks: 4,
        async_commit: true,
        commit_at_tip: false
      )

    chain_dir = Path.join(dir, "regtest")
    lock_path = Guard.os_lock_path(chain_dir)

    # The worker opens the segment to fsync it, and blocks there. The chain state
    # goes on with the handle it has.
    segment = Path.join([chain_dir, "archive", "outputs", "00000.seg"])
    Fifo.make!(segment)

    {:ok, _} =
      Headers.process_headers(n.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    for b <- Enum.take(blocks, 5),
        do: {:ok, _} = State.submit_block(n.chain_state, b, defer: true, requested: true)

    state = Process.whereis(n.chain_state)
    wait_until(fn -> :sys.get_state(state).flushing != nil end)
    worker = :sys.get_state(state).flushing.pid

    pids = [Process.whereis(name), state, Process.whereis(n.headers)]
    refs = Enum.map(pids, &Process.monitor/1)
    Enum.each(pids, &Process.exit(&1, :kill))
    for ref <- refs, do: assert_receive({:DOWN, ^ref, :process, _, _}, 5_000)

    # Time for Node.Runtime, which stops by itself, to give the lock back.
    Process.sleep(500)
    assert Process.alive?(worker)
    assert {:error, :busy} == FileLock.try_lock(lock_path)

    ref = Process.monitor(worker)
    Fifo.release(segment)
    assert_receive {:DOWN, ^ref, :process, _, _}, 5_000
    assert {:ok, lock} = FileLock.lock_with_retry(lock_path)
    FileLock.unlock(lock)
    refute Guard.inspect_lock(chain_dir) == :clean
  end

  test "pipelined async commits with snapshots recover cleanly after brutal kill mid-IBD",
       %{tmp_dir: dir} do
    p = ChainParams.get(:regtest)
    {blocks, _} = SpendChain.build(p.genesis.header, 120)
    ms_block = Enum.at(blocks, 114)
    node_dir = Path.join(dir, "crash_async")
    chain_dir = Path.join(node_dir, "regtest")

    node_opts = [
      assume_valid: "0",
      sync_mode: :milestone,
      milestone: %{height: 115, hash: ms_block.header.hash},
      batch_blocks: 4,
      snapshot_every_commits: 2,
      async_commit: true,
      commit_at_tip: false
    ]

    # Start unlinked node so brutal :kill simulates power loss mid-async-commit.
    name1 = TestNode.unique_name()
    n1 = Exnode.Node.names(name1)
    parent = self()

    spawn(fn ->
      {:ok, pid} =
        Exnode.Node.start_link(
          [
            name: name1,
            chain: :regtest,
            datadir: node_dir,
            connect: [{"127.0.0.1", 1}],
            chain_state_min_heap: 2_000_000,
            gc_probe: false,
            clock: Exnode.Clock.new(),
            snapshots: true
          ] ++ node_opts
        )

      Process.unlink(pid)
      send(parent, {:node_pid, pid})
    end)

    sup1 =
      receive do
        {:node_pid, pid} -> pid
      after
        10_000 -> flunk("crashable node did not start")
      end

    {:ok, _} =
      Headers.process_headers(n1.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    for b <- Enum.take(blocks, 60) do
      {:ok, :stored} = State.submit_block(n1.chain_state, b, defer: true, requested: true)
    end

    wait_until(fn -> State.tip(n1.chain_state).height >= 40 end, 10_000)
    # Brutal kill mid-batch/mid-async-commit!
    os_lock = Runtime.kv(name1).guard.os_lock
    lock_owner = os_lock.owner
    ref = Process.monitor(sup1)
    lock_ref = Process.monitor(lock_owner)
    Process.exit(sup1, :kill)
    assert_receive {:DOWN, ^ref, :process, ^sup1, :killed}, 5_000

    # Two holders of store.lock can outlive the supervisor: the chain state, which
    # traps exits and holds it until its terminate/2 returns, and the flush worker,
    # which is not linked to the node and holds it while it writes. The owner exits
    # once all holders are gone and RocksDB is closed.
    assert_receive {:DOWN, ^lock_ref, :process, ^lock_owner, :normal}, 15_000
    # It also exits normally if the lock helper died, which is not a release.
    refute FileLock.lost?(os_lock)

    # Dirty lock must exist and restore cleanly via Snapshot.restore!
    assert {:dirty, _} = Guard.inspect_lock(chain_dir)
    assert {:ok, _} = Snapshot.restore!(chain_dir)

    # Restart cleanly, submit all 120 blocks, and verify exact UTXO digest.
    %{name: name2, n: n2} = TestNode.start(node_dir, Keyword.put(node_opts, :commit_at_tip, true))

    {:ok, _} =
      Headers.process_headers(n2.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    for b <- blocks do
      {:ok, _} = State.submit_block(n2.chain_state, b, defer: true, requested: true)
    end

    last_h = List.last(blocks).header.hash
    wait_until(fn -> State.tip(n2.chain_state).hash == last_h end, 15_000)
    :ok = State.commit_now(n2.chain_state)
    utxo_recovered = State.with_archive(n2.chain_state, &Archive.utxo_digest/1)
    :ok = stop_supervised!(name2)

    # Compare against clean synchronous full sync.
    %{name: name_ref, n: nref} =
      TestNode.start(Path.join(dir, "ref"), assume_valid: "0", async_commit: false)

    {:ok, _} =
      Headers.process_headers(nref.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

    for b <- blocks do
      {:ok, _} = State.submit_block(nref.chain_state, b, defer: true, requested: true)
    end

    wait_until(fn -> State.tip(nref.chain_state).hash == last_h end, 15_000)
    :ok = State.commit_now(nref.chain_state)
    utxo_ref = State.with_archive(nref.chain_state, &Archive.utxo_digest/1)
    :ok = stop_supervised!(name_ref)

    assert utxo_recovered == utxo_ref
  end
end
