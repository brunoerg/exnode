defmodule Exnode.Chain.TerminateTest do
  @moduledoc """
  When a callback of the chain state exits, `terminate/2` gets the state from
  before that callback. Workers in it may be finished and their monitors used
  up: `terminate/2` must not wait for a `:DOWN` that cannot come, since the
  chain state holds store.lock meanwhile. It still waits for live workers.
  """
  use ExUnit.Case, async: true

  alias Exnode.{Archive, ChainParams}
  alias Exnode.Chain.{Headers, State}
  alias Exnode.Codec.Block
  alias Exnode.Store.KV
  alias Exnode.Test.BlockBuilder, as: BB
  alias Exnode.Test.Fifo

  @moduletag :tmp_dir
  @moduletag :capture_log
  @p ChainParams.get(:regtest)
  @chain Path.expand("../../fixtures/regtest/chain150.bin", __DIR__)

  # Well below what the stale monitors cost: 5 s for each of @pending archive
  # preparations, 30 s for the flush worker.
  @limit 15_000
  @pending 6

  defp start(dir, opts) do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, staging} = KV.open(Path.join(dir, "staging"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)

    {:ok, cs} =
      State.start_link(
        [params: @p, headers: hs, kv: kv, staging_kv: staging, hot: Path.join(dir, "hot")] ++
          [commit_at_tip: false, batch_ms: 3_600_000, batch_ms_behind: 3_600_000] ++ opts
      )

    Process.unlink(cs)
    bs = for raw <- BB.read_chain(@chain), do: elem(Block.decode_exact(raw), 1)
    {:ok, _} = Headers.process_headers(hs, Enum.map(bs, & &1.header))
    %{cs: cs, ref: Process.monitor(cs), bs: bs}
  end

  test "a crash that cancelled the plan does not wait for its archive preparations again",
       %{tmp_dir: dir} do
    test = self()

    # Every preparation blocks until told to go on.
    prep_hook = fn b ->
      send(test, {:preparing, b.header.hash, self()})

      receive do
        :go -> :ok
      end
    end

    %{cs: cs, ref: ref, bs: bs} =
      start(dir,
        pipeline_depth: @pending + 1,
        test_archive_prep_hook: prep_hook,
        test_archive_hook: fn _ -> raise "injected archive bug" end
      )

    # The first block last: it connects the whole path in one plan.
    [first | rest] = Enum.take(bs, @pending + 1)
    for b <- Enum.reverse(rest), do: {:ok, :stored} = State.submit_block(cs, b, defer: true)
    {:ok, :stored} = State.submit_block(cs, first, defer: true)

    [head | pending] =
      for b <- [first | rest] do
        hash = b.header.hash
        assert_receive {:preparing, ^hash, pid}, 10_000
        pid
      end

    # Answered between callbacks: all preparations are in the state that the
    # crashing callback starts from.
    _ = State.tip(cs)

    # The head is archived and crashes. That callback cancels the plan (kills and
    # demonitors the other preparations), then exits.
    send(head, :go)
    assert_receive {:DOWN, ^ref, :process, ^cs, reason}, @limit
    assert {:shutdown, {:archive_crashed, _}} = reason
    for pid <- pending, do: refute(Process.alive?(pid))
  end

  # A state whose flush worker is blocked opening a segment to fsync it.
  defp start_flushing(dir) do
    %{cs: cs, bs: bs} = ctx = start(dir, async_commit: true, batch_blocks: 4)
    segment = Path.join([dir, "hot", "outputs", "00000.seg"])
    Fifo.make!(segment)
    for b <- Enum.take(bs, 4), do: {:ok, _} = State.submit_block(cs, b, defer: true)

    Exnode.Test.Wait.wait_until(fn -> :sys.get_state(cs).flushing != nil end)
    st = :sys.get_state(cs)
    assert Archive.committed_tip(st.a).height == 0
    witness = Path.join(st.a.segs.witness.dir, "00000.seg")
    Map.merge(ctx, %{worker: st.flushing.pid, segment: segment, witness: witness})
  end

  test "a crash on a failed flush does not wait for the finished worker", %{tmp_dir: dir} do
    %{cs: cs, ref: ref, worker: worker, segment: segment, witness: witness} = start_flushing(dir)
    worker_ref = Process.monitor(worker)

    # Remove a segment the worker has not opened yet (:witness follows :outputs
    # in a.segs) so run_flush_io fails with :enoent on every OS. Relying on
    # fsync(2) failing on the FIFO only works on Linux: on macOS fsync on a
    # FIFO returns 0, so the flush succeeds and the chain state never crashes.
    File.rm!(witness)
    Fifo.release(segment)
    assert_receive {:DOWN, ^worker_ref, :process, ^worker, :normal}, 10_000
    assert_receive {:DOWN, ^ref, :process, ^cs, reason}, @limit
    refute reason in [:normal, :shutdown]
  end

  test "terminate waits for a flush worker that still writes", %{tmp_dir: dir} do
    %{cs: cs, ref: ref, worker: worker, segment: segment} = start_flushing(dir)
    worker_ref = Process.monitor(worker)

    Process.exit(cs, :boom)
    refute_receive {:DOWN, ^ref, :process, ^cs, _}, 500
    assert Process.alive?(worker)

    Fifo.release(segment)
    assert_receive {:DOWN, ^worker_ref, :process, ^worker, :normal}, 10_000
    assert_receive {:DOWN, ^ref, :process, ^cs, :boom}, @limit
  end
end
