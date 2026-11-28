defmodule Exnode.Chain.Wave3OutcomeTest do
  use ExUnit.Case, async: true
  import ExUnit.CaptureLog

  alias Exnode.ChainParams
  alias Exnode.Chain.{HeaderIndex, Headers, Outcome, State}
  alias Exnode.Codec.Block
  alias Exnode.Shadow.Monitor
  alias Exnode.Store.KV
  alias Exnode.Test.BlockBuilder, as: BB
  alias Exnode.Validation.ScriptExec

  @moduletag :tmp_dir
  @p ChainParams.get(:regtest)
  @chain Path.expand("../../fixtures/regtest/chain150.bin", __DIR__)
  @coin 100_000_000

  defp chain_blocks,
    do: for(raw <- BB.read_chain(@chain), do: elem(Block.decode_exact(raw), 1))

  defp start_with_shadow(dir, state_opts \\ []) do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    {:ok, mon} = Monitor.start_link(chain: :regtest, dir: dir, headers: hs)

    {:ok, cs} =
      State.start_link(
        [
          params: @p,
          headers: hs,
          kv: kv,
          hot: Path.join(dir, "hot"),
          shadow_monitor: mon
        ] ++ state_opts
      )

    :ok = GenServer.call(mon, {:set_chain_state, cs})
    %{cs: cs, mon: mon, hs: hs, kv: kv}
  end

  describe "Outcome pure classification table" do
    test "header_invalidation?/2 respects CheckBlock CVE-2012-2459 protection and non-consensus kinds" do
      for kind <- [
            :consensus,
            :mutated,
            :crash,
            :local,
            :quarantined,
            :invalid_header,
            :invalid_prev,
            :missing_prev,
            :cached_invalid
          ] do
        refute Outcome.header_invalidation?(:check_block, kind)
      end

      for stage <- [:contextual, :connect] do
        assert Outcome.header_invalidation?(stage, :consensus)
        assert Outcome.header_invalidation?(stage, :invalid_prev)
        refute Outcome.header_invalidation?(stage, :mutated)
        refute Outcome.header_invalidation?(stage, :crash)
        refute Outcome.header_invalidation?(stage, :local)
        refute Outcome.header_invalidation?(stage, :quarantined)
        refute Outcome.header_invalidation?(stage, :cached_invalid)
      end
    end

    test "quarantine?/1, shadow_reportable_rejection?/2, and peer_action/3" do
      assert Outcome.quarantine?(:crash)
      assert Outcome.quarantine?(:local)
      refute Outcome.quarantine?(:consensus)
      refute Outcome.quarantine?(:mutated)
      refute Outcome.quarantine?(:quarantined)

      assert Outcome.shadow_reportable_rejection?(:consensus, false)
      assert Outcome.shadow_reportable_rejection?(:invalid_header, false)
      refute Outcome.shadow_reportable_rejection?(:consensus, true)
      refute Outcome.shadow_reportable_rejection?(:mutated, false)
      refute Outcome.shadow_reportable_rejection?(:crash, false)
      refute Outcome.shadow_reportable_rejection?(:local, false)
      refute Outcome.shadow_reportable_rejection?(:quarantined, false)
      refute Outcome.shadow_reportable_rejection?(:missing_prev, false)

      for kind <- [:crash, :local, :quarantined],
          inbound <- [true, false],
          compact <- [true, false] do
        assert Outcome.peer_action(kind, inbound, compact) == :ignore
      end

      assert Outcome.peer_action(:consensus, true, false) == :misbehaving
      assert Outcome.peer_action(:consensus, true, true) == :ignore
      assert Outcome.peer_action(:mutated, false, false) == :misbehaving
      assert Outcome.peer_action(:mutated, false, true) == :ignore
      assert Outcome.peer_action(:cached_invalid, false, false) == :misbehaving
      assert Outcome.peer_action(:cached_invalid, true, false) == :ignore
      assert Outcome.peer_action(:cached_invalid, false, true) == :ignore
    end
  end

  test "mutated duplicate of tip and CheckBlock :crash quarantine (with CheckBlock :consensus on reconsider) preserve CVE-2012-2459 and shadow liveness",
       %{tmp_dir: dir} do
    n = start_with_shadow(dir)
    bs = Enum.take(chain_blocks(), 5)
    for b <- bs, do: {:ok, :connected} = State.submit_block(n.cs, b)
    assert %{divergences: 0} = Monitor.drain(n.mon)

    tip_blk = List.last(bs)

    mutated = %Block{
      header: tip_blk.header,
      txs: [BB.coinbase(5, 50 * @coin, <<0x52>>)],
      raw: tip_blk.raw
    }

    assert {:error, {:mutated, _}} = State.submit_block(n.cs, mutated)
    assert %{divergences: 0} = Monitor.drain(n.mon)
    assert GenServer.call(n.cs, :halted) == false
    assert HeaderIndex.lookup(Headers.index(n.hs), tip_blk.header.hash).status != :failed

    # Valid block quarantined on CheckBlock :crash: durable :poisoned written,
    # header remains :valid_header, shadow never halts, reconsider connects it.
    b6 = BB.build(tip_blk.header, [BB.coinbase(6, 50 * @coin)])

    capture_log(fn ->
      assert {:error, {:crash, "signet kernel error"}} =
               State.submit_block(n.cs, b6, checked: {:error, {:crash, "signet kernel error"}})
    end)

    assert State.poisoned(n.cs) == [b6.header.hash]
    assert {:ok, _} = KV.get(n.kv, :poisoned, b6.header.hash)
    assert HeaderIndex.lookup(Headers.index(n.hs), b6.header.hash).status == :valid_header
    assert {:error, {:quarantined, _}} = State.submit_block(n.cs, b6)
    assert %{divergences: 0} = Monitor.drain(n.mon)
    assert GenServer.call(n.cs, :halted) == false

    capture_log(fn -> assert State.reconsider_poisoned(n.cs) == [b6.header.hash] end)
    assert State.tip(n.cs).hash == b6.header.hash
    assert %{divergences: 0} = Monitor.drain(n.mon)
    assert GenServer.call(n.cs, :halted) == false

    # Regression (P0 #2): an unchecked CheckBlock-invalid block quarantined via
    # :crash and later reconsidered runs unchecked_check_block in prepare_next;
    # its :check_block stage must NOT mark the header :failed!
    bad_cb_multi =
      BB.build(b6.header, [
        BB.coinbase(7, 50 * @coin),
        BB.coinbase(7, 1, <<0x52>>)
      ])

    capture_log(fn ->
      assert {:error, {:crash, "transient signet crash"}} =
               State.submit_block(n.cs, bad_cb_multi,
                 checked: {:error, {:crash, "transient signet crash"}}
               )

      assert State.reconsider_poisoned(n.cs) == [bad_cb_multi.header.hash]
      _ = State.tip(n.cs)
    end)

    assert State.tip(n.cs).hash == b6.header.hash

    assert HeaderIndex.lookup(Headers.index(n.hs), bad_cb_multi.header.hash).status ==
             :valid_header

    assert %{divergences: 0} = Monitor.drain(n.mon)
    assert GenServer.call(n.cs, :halted) == false
  end

  test "multi-turn reorg (both failed-reorg fallback and uncommitted winning tip) causes zero Shadow tip_mismatch",
       %{tmp_dir: dir} do
    # 1. Failed multi-turn reorg (activation_step: 1, batch_blocks: 1):
    # A1->A2->A3 active; fork A1->B2->B3(invalid)->B4 arrives.
    # Turn 1 connects B2, Turn 2 fails B3 (plan becomes nil, retarget: true),
    # Turn 3 recovers A2->A3. Must never flush mid-reorg tip B2 to Shadow!
    dir1 = Path.join(dir, "failed_reorg")
    File.mkdir_p!(dir1)
    n1 = start_with_shadow(dir1, activation_step: 1, batch_blocks: 1)
    bs = Enum.take(chain_blocks(), 3)
    for b <- bs, do: {:ok, :connected} = State.submit_block(n1.cs, b)
    assert %{divergences: 0} = Monitor.drain(n1.mon)

    base = hd(bs).header
    b2 = BB.build(base, [BB.coinbase(2, 50 * @coin, <<0x52>>)])
    # Invalid coinbase amount (connect-stage consensus failure on turn 2)
    b3_bad = BB.build(b2.header, [BB.coinbase(3, 50 * @coin + 1, <<0x52>>)])
    b4 = BB.build(b3_bad.header, [BB.coinbase(4, 50 * @coin, <<0x52>>)])

    capture_log(fn ->
      assert {:ok, :stored} = State.submit_block(n1.cs, b2, requested: true)
      assert {:ok, :stored} = State.submit_block(n1.cs, b3_bad, requested: true)
      _ = State.submit_block(n1.cs, b4, requested: true)
      _ = State.tip(n1.cs)
    end)

    assert State.tip(n1.cs).hash == List.last(bs).header.hash
    assert %{divergences: 0} = Monitor.drain(n1.mon)
    assert GenServer.call(n1.cs, :halted) == false

    # 2. Successful reorg whose winning tip (f4) would otherwise stay uncommitted
    # because headers extend to f5 and batch_blocks == 2 (f2,f3 commit with equal work to A3):
    dir2 = Path.join(dir, "uncommitted_reorg_tip")
    File.mkdir_p!(dir2)
    n2 = start_with_shadow(dir2, activation_step: 1, batch_blocks: 2)
    for b <- bs, do: {:ok, :connected} = State.submit_block(n2.cs, b)
    assert %{divergences: 0} = Monitor.drain(n2.mon)

    f2 = BB.build(base, [BB.coinbase(2, 50 * @coin, <<0x53>>)])
    f3 = BB.build(f2.header, [BB.coinbase(3, 50 * @coin, <<0x53>>)])
    f4 = BB.build(f3.header, [BB.coinbase(4, 50 * @coin, <<0x53>>)])
    f5 = BB.build(f4.header, [BB.coinbase(5, 50 * @coin, <<0x53>>)])
    {:ok, _} = Headers.process_headers(n2.hs, [f2.header, f3.header, f4.header, f5.header])

    assert {:ok, :stored} = State.submit_block(n2.cs, f2, requested: true)
    assert {:ok, :stored} = State.submit_block(n2.cs, f3, requested: true)
    assert {:ok, :connected} = State.submit_block(n2.cs, f4, requested: true)
    assert State.tip(n2.cs).hash == f4.header.hash
    assert %{divergences: 0} = Monitor.drain(n2.mon)
    assert GenServer.call(n2.cs, :halted) == false
  end

  test "ScriptExec ignores stale :done from dead worker and mismatched job id from live worker" do
    test_pid = self()

    run = fn job ->
      send(test_pid, {:running, job.tag, self()})

      receive do
        :go -> :ok
      end
    end

    {:ok, ex} = ScriptExec.start_link(workers: 1, run: run)
    st0 = :sys.get_state(ex)
    [w] = Map.keys(st0.workers)

    # 1. Live worker with wrong job id: ignored, worker stays busy on real job.
    ScriptExec.submit(ex, [%{tag: :j1, group: :g1, prio: {1, 0}, checks: [], flags: 0}])
    assert_receive {:running, :j1, ^w}, 2_000
    send(ex, {:done, w, 999_999, :ok, %{native_us: 0, txs: 1}})
    _ = ScriptExec.stats(ex)
    st_mid = :sys.get_state(ex)
    assert st_mid.idle == []
    assert st_mid.workers[w] != :idle

    send(w, :go)
    assert_receive {:script_exec, :j1, :ok, _}, 2_000

    # 2. Dead worker stale :done: ignored, never resurrected into workers or idle.
    capture_log(fn ->
      Process.exit(w, :kill)
      _ = ScriptExec.stats(ex)
    end)

    st1 = :sys.get_state(ex)
    [replacement] = Map.keys(st1.workers)
    assert replacement != w

    send(ex, {:done, w, 999, :ok, %{native_us: 0, txs: 1}})
    _ = ScriptExec.stats(ex)

    st2 = :sys.get_state(ex)
    refute Map.has_key?(st2.workers, w)
    refute Enum.member?(st2.idle, w)
    assert Map.keys(st2.workers) == [replacement]
  end
end
