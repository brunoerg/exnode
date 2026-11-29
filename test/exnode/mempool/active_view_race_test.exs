defmodule Exnode.Mempool.ActiveViewRaceTest do
  @moduledoc """
  Tests for lock-free `Chain.View` active coin reads (`Chain.View.resolve_active/2`
  seqlock) and non-blocking `Mempool.sync_to/2`.
  """
  use ExUnit.Case, async: true

  alias Exnode.ChainParams
  alias Exnode.Chain.{Headers, State, View}
  alias Exnode.Codec.Tx
  alias Exnode.Mempool
  alias Exnode.Store.KV
  alias Exnode.Test.BlockBuilder, as: BB

  @moduletag :tmp_dir
  @p ChainParams.get(:regtest)
  @spk <<0, 32>> <> :crypto.hash(:sha256, <<0x51>>)

  defp spend({txid, vout, value}, fee \\ 2_000) do
    ins = [
      %Tx.In{
        prev_hash: txid,
        prev_index: vout,
        script_sig: <<>>,
        sequence: 0xFFFFFFFD,
        witness: [<<0x51>>]
      }
    ]

    outs = [%Tx.Out{value: value - fee, script_pubkey: @spk}]
    BB.finalize(%Tx{version: 2, inputs: ins, outputs: outs, locktime: 0})
  end

  defp build_chain(prev, heights) do
    Enum.map_reduce(heights, prev, fn h, prev_hdr ->
      b =
        BB.build(prev_hdr, [
          BB.coinbase_with(h, 50 * 100_000_000, outputs: [{50 * 100_000_000, @spk}])
        ])

      {b, b.header}
    end)
  end

  test "mempool_view reads lock-free from Chain.View even when Chain.State is suspended", %{
    tmp_dir: dir
  } do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    cs_name = :"cs_lockfree_#{System.unique_integer([:positive])}"
    mp_name = :"mp_lockfree_#{System.unique_integer([:positive])}"

    {:ok, cs_pid} =
      State.start_link(
        name: cs_name,
        params: @p,
        headers: hs,
        kv: kv,
        hot: Path.join(dir, "hot"),
        mempool: mp_name,
        commit_at_tip: false,
        batch_blocks: 500
      )

    {blocks, _} = build_chain(@p.genesis.header, 1..105)
    for b <- blocks, do: {:ok, :connected} = State.submit_block(cs_name, b)

    # Confirm blocks are uncommitted in overlay/batch (committed height < 105).
    view = View.view(cs_name)
    assert View.view_tip(view).height == 105
    assert rem(View.view_active_gen(view), 2) == 0

    {:ok, mp} =
      Mempool.start_link(
        name: mp_name,
        chain_state: cs_name,
        headers: hs,
        params: @p
      )

    # Suspend Chain.State to prove mempool_view + Mempool.accept do not call into Chain.State.
    :ok = :sys.suspend(cs_pid)

    try do
      cb1 = hd(hd(blocks).txs)
      cb_last = hd(List.last(blocks).txs)
      missing_op = {:crypto.strong_rand_bytes(32), 0}
      bad_vout_op = {cb_last.txid, 99}

      {tip, coins} =
        State.mempool_view(cs_name, [{cb1.txid, 0}, {cb_last.txid, 0}, missing_op, bad_vout_op])

      assert tip.height == 105
      assert {:ok, %{value: 5_000_000_000, height: 1, coinbase: true}} = coins[{cb1.txid, 0}]

      assert {:ok, %{value: 5_000_000_000, height: 105, coinbase: true}} =
               coins[{cb_last.txid, 0}]

      assert coins[missing_op] == :missing
      assert coins[bad_vout_op] == :missing

      # A full Mempool.accept succeeds while Chain.State is completely suspended.
      tx = spend({cb1.txid, 0, 50 * 100_000_000})
      assert {:ok, _} = Mempool.accept(mp, tx)
      assert Mempool.has?(mp, tx.txid)
    after
      :sys.resume(cs_pid)
    end
  end

  test "concurrent mempool_view reads during connects, commits, and reorgs stay consistent", %{
    tmp_dir: dir
  } do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    cs_name = :"cs_race_#{System.unique_integer([:positive])}"

    {:ok, _cs} =
      State.start_link(
        name: cs_name,
        params: @p,
        headers: hs,
        kv: kv,
        hot: Path.join(dir, "hot"),
        commit_at_tip: false,
        batch_blocks: 10
      )

    {base, hdr10} = build_chain(@p.genesis.header, 1..10)
    for b <- base, do: {:ok, :connected} = State.submit_block(cs_name, b)
    base_op = {hd(hd(base).txs).txid, 0}

    {branch_a, _} = build_chain(hdr10, 11..15)
    # Alternate longer fork from height 10 with distinct coinbase script.
    alt_spk = <<0, 32>> <> :crypto.hash(:sha256, <<0x52>>)

    {branch_b, _} =
      Enum.map_reduce(11..18, hdr10, fn h, prev_hdr ->
        b =
          BB.build(
            prev_hdr,
            [BB.coinbase_with(h, 49 * 100_000_000, outputs: [{49 * 100_000_000, alt_spk}])],
            time: prev_hdr.time + 1
          )

        {b, b.header}
      end)

    a_op = {hd(hd(branch_a).txs).txid, 0}
    b_op = {hd(hd(branch_b).txs).txid, 0}

    stop = :atomics.new(1, [])

    reader =
      Task.async(fn ->
        Stream.repeatedly(fn -> :atomics.get(stop, 1) end)
        |> Stream.take_while(&(&1 == 0))
        |> Enum.reduce(0, fn _, n ->
          {tip, coins} = State.mempool_view(cs_name, [base_op, a_op, b_op])
          assert match?({:ok, %{height: 1}}, coins[base_op])
          # Branch A and Branch B coinbases can never both exist simultaneously.
          refute match?({:ok, _}, coins[a_op]) and match?({:ok, _}, coins[b_op])
          assert tip.height >= 10
          n + 1
        end)
      end)

    for b <- branch_a, do: {:ok, :connected} = State.submit_block(cs_name, b)
    State.commit_now(cs_name)
    {:ok, _} = Headers.process_headers(hs, Enum.map(branch_b, & &1.header))

    for b <- branch_b do
      res = State.submit_block(cs_name, b, requested: true)
      assert match?({:ok, _}, res), "unexpected submit_block result: #{inspect(res)}"
    end

    assert State.tip(cs_name).height == 18
    State.commit_now(cs_name)

    :atomics.put(stop, 1, 1)
    reads = Task.await(reader, 10_000)
    assert reads > 0

    {tip, coins} = State.mempool_view(cs_name, [base_op, a_op, b_op])
    assert tip.height == 18
    assert coins[a_op] == :missing
    assert match?({:ok, %{height: 11}}, coins[b_op])
  end

  test "Mempool.sync_to/2 does not block other Mempool calls while waiting for tip", %{
    tmp_dir: dir
  } do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    cs_name = :"cs_syncto_#{System.unique_integer([:positive])}"
    mp_name = :"mp_syncto_#{System.unique_integer([:positive])}"

    {:ok, _cs} =
      State.start_link(
        name: cs_name,
        params: @p,
        headers: hs,
        kv: kv,
        hot: Path.join(dir, "hot"),
        mempool: mp_name
      )

    {:ok, mp} =
      Mempool.start_link(
        name: mp_name,
        chain_state: cs_name,
        headers: hs,
        params: @p
      )

    {blocks, _} = build_chain(@p.genesis.header, 1..2)
    [b1, b2] = blocks

    waiter = Task.async(fn -> Mempool.sync_to(mp, b2.header.hash) end)

    # While waiter is blocked on sync_to(b2), other Mempool calls return immediately.
    {size_us, 0} = :timer.tc(fn -> Mempool.size(mp) end)
    assert size_us < 200_000

    {:ok, :connected} = State.submit_block(cs_name, b1)
    {:ok, :connected} = State.submit_block(cs_name, b2)

    assert :ok = Task.await(waiter, 5_000)
    assert :sys.get_state(mp).tip_hash == b2.header.hash
  end

  test "View.with_active_mutation/2 invalidates overlay on exception", %{tmp_dir: dir} do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    cs_name = :"cs_mut_err_#{System.unique_integer([:positive])}"

    {:ok, _cs} =
      State.start_link(
        name: cs_name,
        params: @p,
        headers: hs,
        kv: kv,
        hot: Path.join(dir, "hot")
      )

    view = View.new(kv)
    ref_view = View.view(cs_name)
    # Populate local view from live archive view, then simulate a mid-mutation crash.
    for k <- [:tip, :reader, :overlay],
        [{^k, v}] <- [:ets.lookup(ref_view, k)],
        do: :ets.insert(view, {k, v})

    assert {:ok, _} = View.resolve_active(view, [])

    assert_raise RuntimeError, "boom", fn ->
      View.with_active_mutation(view, fn -> raise "boom" end)
    end

    # Overlay is invalidated so lock-free readers fall back instead of trusting
    # a half-mutated native table.
    assert View.resolve_active(view, []) == :retry
  end

  test "submit_package, submit_package_async, and test_accept reject with tip-changed when pool tip lags Chain.View",
       %{tmp_dir: dir} do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    cs_name = :"cs_pkg_skew_#{System.unique_integer([:positive])}"
    mp_name = :"mp_pkg_skew_#{System.unique_integer([:positive])}"

    {:ok, _cs} =
      State.start_link(
        name: cs_name,
        params: @p,
        headers: hs,
        kv: kv,
        hot: Path.join(dir, "hot")
      )

    # Note: Chain.State has no mempool configured so submitting a block updates
    # Chain.View without delivering {:mempool_update, ...} to Mempool.
    {blocks, hdr} = build_chain(@p.genesis.header, 1..101)
    for b <- blocks, do: {:ok, :connected} = State.submit_block(cs_name, b)

    {:ok, mp} =
      Mempool.start_link(
        name: mp_name,
        chain_state: cs_name,
        headers: hs,
        params: @p,
        verify: fn _, _, _ -> :ok end
      )

    # Put one tx in Mempool at tip 101 so the pool is non-empty.
    # Mempool initialized tip_hash from Chain.View on start (no manual poke needed).
    assert :sys.get_state(mp).tip_hash == hdr.hash
    p2wpkh = <<0, 20, 1::160>>
    cb1 = hd(hd(blocks).txs)
    tx_in_pool = BB.tx([{cb1.txid, 0}], [{49 * 100_000_000, p2wpkh}])
    assert {:ok, _} = Mempool.accept(mp, tx_in_pool)

    # Connect block 102 on Chain.State without delivering the update to Mempool.
    {[b102], _} = build_chain(hdr, 102..102)
    {:ok, :connected} = State.submit_block(cs_name, b102)

    cb2 = hd(Enum.at(blocks, 1).txs)
    parent = BB.tx([{cb2.txid, 0}], [{49 * 100_000_000, p2wpkh}])
    child = BB.tx([{parent.txid, 0}], [{48 * 100_000_000, p2wpkh}])

    assert %{state: {:reconsiderable, "tip-changed", ""}, txs: %{}} =
             Mempool.submit_package(mp, [parent, child])

    assert %{state: {:reconsiderable, "tip-changed", ""}, txs: %{}} =
             Mempool.submit_package(mp, [parent, child], unbroadcast: true)

    ref = make_ref()
    :ok = Mempool.submit_package_async(mp, [parent, child], self(), {:pkg, ref})

    assert_receive {{:pkg, ^ref}, %{state: {:reconsiderable, "tip-changed", ""}, txs: %{}}},
                   1_000

    assert %{state: {:reconsiderable, "tip-changed", ""}, txs: %{}} =
             Mempool.test_accept(mp, [parent, child])

    assert [{:error, ^parent, %{result: :reconsiderable, reason: "tip-changed"}}] =
             Mempool.test_accept(mp, [parent])

    # RPC testmempoolaccept surfaces package-error on tip-changed for multi-tx packages.
    ctx = %{chain_state: cs_name, headers: hs, mempool: mp, params: @p}

    raws =
      Enum.map([parent, child], fn tx ->
        tx |> Exnode.Codec.Tx.encode() |> IO.iodata_to_binary() |> Base.encode16(case: :lower)
      end)

    {:ok, json} = Exnode.RPC.Methods.call("testmempoolaccept", [raws], ctx)
    decoded = json |> Jason.encode!() |> Jason.decode!()
    assert Enum.all?(decoded, &(&1["package-error"] == "tip-changed"))
  end

  test "finish_accept rejects with tip-changed when Chain.View advances before :mempool_update arrives",
       %{tmp_dir: dir} do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    cs_name = :"cs_finish_skew_#{System.unique_integer([:positive])}"
    mp_name = :"mp_finish_skew_#{System.unique_integer([:positive])}"

    {:ok, _cs} =
      State.start_link(
        name: cs_name,
        params: @p,
        headers: hs,
        kv: kv,
        hot: Path.join(dir, "hot")
      )

    # No mempool configured on Chain.State: block 102 will advance Chain.View
    # without sending {:mempool_update, ...} to Mempool.
    {blocks, hdr} = build_chain(@p.genesis.header, 1..101)
    for b <- blocks, do: {:ok, :connected} = State.submit_block(cs_name, b)

    test_pid = self()

    verify = fn _raw, _spent, _flags ->
      send(test_pid, {:verifying, self()})
      receive do: (:go -> :ok)
    end

    {:ok, mp} =
      Mempool.start_link(
        name: mp_name,
        chain_state: cs_name,
        headers: hs,
        params: @p,
        verify: verify
      )

    p2wpkh = <<0, 20, 1::160>>
    cb1 = hd(hd(blocks).txs)
    tx = BB.tx([{cb1.txid, 0}], [{49 * 100_000_000, p2wpkh}])

    task = Task.async(fn -> Mempool.accept(mp, tx) end)
    assert_receive {:verifying, worker}, 2_000

    # Mine block 102 spending/advancing the chain while scripts are still running,
    # before Mempool receives {:mempool_update, ...}.
    {[b102], _} = build_chain(hdr, 102..102)
    {:ok, :connected} = State.submit_block(cs_name, b102)

    send(worker, :go)

    assert {:error, %{result: :reconsiderable, reason: "tip-changed"}} =
             Task.await(task, 5_000)

    refute Mempool.has?(mp, tx.txid)
    assert Mempool.size(mp) == 0
  end

  test "commit keeps active_gen even during disk fsync (Segments.sync + KV.write)", %{
    tmp_dir: dir
  } do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    cs_name = :"cs_fsync_seqlock_#{System.unique_integer([:positive])}"

    {:ok, cs} =
      State.start_link(
        name: cs_name,
        params: @p,
        headers: hs,
        kv: kv,
        hot: Path.join(dir, "hot"),
        batch_blocks: 10,
        commit_at_tip: false
      )

    {blocks, _} = build_chain(@p.genesis.header, 1..2)
    {:ok, _} = Headers.process_headers(hs, Enum.map(blocks, & &1.header))
    for b <- blocks, do: {:ok, :stored} = State.submit_block(cs_name, b, defer: true)
    assert :ok = wait_for_tip(cs_name, 2, 100)
    assert length(:sys.get_state(cs_name).uncommitted) == 2

    view = View.view(cs_name)
    op1 = {hd(hd(blocks).txs).txid, 0}

    # Trace KV.write/3 and View.bump_active_gen/1 on Chain.State during commit
    # to confirm KV.write/3 executes before the seqlock enters its odd window.
    :erlang.trace(cs, true, [:call])
    :erlang.trace_pattern({Exnode.Store.KV, :write, 3}, true, [:local])
    :erlang.trace_pattern({Exnode.Chain.View, :bump_active_gen, 1}, true, [:local])

    gen_before = View.view_active_gen(view)
    assert rem(gen_before, 2) == 0

    try do
      :ok = State.commit_now(cs_name)
    after
      :erlang.trace_pattern({Exnode.Store.KV, :write, 3}, false, [:local])
      :erlang.trace_pattern({Exnode.Chain.View, :bump_active_gen, 1}, false, [:local])

      try do
        :erlang.trace(cs, false, [:call])
      rescue
        ArgumentError -> :ok
      end
    end

    # Collect ordered call trace from Chain.State during commit_now:
    # KV.write/3 must occur BEFORE the first bump_active_gen/1 (so active_gen
    # remained even throughout Segments.sync and KV.write fsync).
    events =
      Stream.unfold(:ok, fn :ok ->
        receive do
          {:trace, ^cs, :call, {mod, fun, _args}} -> {{mod, fun}, :ok}
        after
          0 -> nil
        end
      end)
      |> Enum.to_list()

    kv_write_idx = Enum.find_index(events, &(&1 == {Exnode.Store.KV, :write}))
    first_bump_idx = Enum.find_index(events, &(&1 == {Exnode.Chain.View, :bump_active_gen}))

    assert kv_write_idx != nil
    assert first_bump_idx != nil
    assert kv_write_idx < first_bump_idx

    assert View.view_active_gen(view) == gen_before + 2

    assert {:ok, {%{height: 2}, %{^op1 => {:ok, %{height: 1}}}}} =
             View.resolve_active(view, [op1])
  end

  defp wait_for_tip(_cs, _height, 0), do: :timeout

  defp wait_for_tip(cs, height, n) do
    if State.tip(cs).height == height do
      :ok
    else
      Process.sleep(20)
      wait_for_tip(cs, height, n - 1)
    end
  end
end
