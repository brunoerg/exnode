defmodule Exnode.Store.GuardTest do
  use ExUnit.Case, async: true
  import ExUnit.CaptureLog

  alias Exnode.Store.{FileLock, Guard, KV}

  @moduletag :tmp_dir

  test "clean acquire, clean mark, and release removes flush.lock and allows reopen", %{
    tmp_dir: dir
  } do
    assert Guard.inspect_lock(dir) == :clean
    g = Guard.acquire!(dir, name: "canonical")
    assert File.exists?(Guard.lock_path(dir))
    assert {:dirty, %{status: :open, store: "canonical"}} = Guard.inspect_lock(dir)
    assert :ok == Guard.check!(g)
    refute Guard.faulted?(g)
    refute Guard.clean_close_ready?(g)

    :ok = Guard.mark_clean_close!(g)
    assert Guard.clean_close_ready?(g)
    assert :ok == Guard.release_clean!(g)
    refute File.exists?(Guard.lock_path(dir))
    assert Guard.inspect_lock(dir) == :clean

    # Reopen succeeds cleanly.
    g2 = Guard.acquire!(dir, name: "canonical", require_clean_mark: false)
    assert :ok == Guard.release_clean!(g2)
  end

  test "dirty flush.lock refuses acquire! before opening store", %{tmp_dir: dir} do
    g = Guard.acquire!(dir, name: "canonical")
    # Simulate crash: abandon without releasing flush.lock.
    Guard.abandon(g)
    assert File.exists?(Guard.lock_path(dir))

    assert_raise Exnode.StorageError, ~r/did not close cleanly/, fn ->
      Guard.acquire!(dir, name: "canonical")
    end

    # flush.lock stays intact until explicit restore removes it.
    assert File.exists?(Guard.lock_path(dir))
    :ok = Guard.remove_lock_for_restore!(dir)
    assert Guard.inspect_lock(dir) == :clean
  end

  test "release_clean! keeps flush.lock if primary writer did not mark clean close", %{
    tmp_dir: dir
  } do
    g = Guard.acquire!(dir, name: "canonical")

    log =
      capture_log(fn ->
        assert {:kept, :unclean} == Guard.release_clean!(g)
      end)

    assert log =~ "did not complete clean close"
    assert File.exists?(Guard.lock_path(dir))
    assert {:dirty, %{status: :open}} = Guard.inspect_lock(dir)
  end

  test "first storage fault latches permanently, fires callback once, persists into flush.lock, and blocks release",
       %{tmp_dir: dir} do
    me = self()
    g = Guard.acquire!(dir, name: "canonical", on_fault: &send(me, {:faulted, &1}))
    Guard.mark_clean_close!(g)

    log =
      capture_log(fn ->
        Guard.latch_fault(g, :segments, {:eio, 0}, "disk read error")
        # Second fault must not overwrite the first or re-trigger on_fault.
        Guard.latch_fault(g, :kv, :corruption, "secondary cascading error")
      end)

    assert log =~ "STORAGE FAULT LATCHED"
    assert_received {:faulted, %{source: :segments, message: "disk read error"}}
    refute_received {:faulted, _}

    assert Guard.faulted?(g)
    assert %{source: :segments, message: "disk read error"} = Guard.fault_info(g)
    refute Guard.clean_close_ready?(g)

    # Subsequent mark_clean_close! cannot clear a latched fault.
    Guard.mark_clean_close!(g)
    refute Guard.clean_close_ready?(g)

    # Every subsequent check! raises StorageError.
    assert_raise Exnode.StorageError, ~r/halted after latched storage fault/, fn ->
      Guard.check!(g)
    end

    # release_clean! refuses to delete flush.lock.
    capture_log(fn ->
      assert {:kept, :faulted} == Guard.release_clean!(g)
    end)

    assert {:faulted, %{source: :segments, message: "disk read error"}} = Guard.inspect_lock(dir)

    # Reopen fails loudly with faulted_store.
    assert_raise Exnode.StorageError, ~r/halted after a storage fault/, fn ->
      Guard.acquire!(dir, name: "canonical")
    end
  end

  test "ensure_restore_lock! writes a restoring marker on a clean store only", %{tmp_dir: dir} do
    # Clean (and even missing) directory: a durable dirty lock that blocks acquire!.
    clean = Path.join(dir, "clean")
    assert :ok == Guard.ensure_restore_lock!(clean, name: "canonical")

    assert {:dirty, %{status: :open, restoring: true, store: "canonical"}} =
             Guard.inspect_lock(clean)

    assert_raise Exnode.StorageError, ~r/did not close cleanly/, fn -> Guard.acquire!(clean) end

    # Existing locks are left byte-identical, whatever their state.
    dirty = Path.join(dir, "dirty")
    Guard.abandon(Guard.acquire!(dirty))

    faulted = Path.join(dir, "faulted")
    g = Guard.acquire!(faulted)
    capture_log(fn -> Guard.latch_fault(g, :kv, :eio, "io error") end)
    Guard.abandon(g)

    corrupt = Path.join(dir, "corrupt")
    File.mkdir_p!(corrupt)
    File.write!(Guard.lock_path(corrupt), "garbage")

    for d <- [clean, dirty, faulted, corrupt] do
      before = File.read!(Guard.lock_path(d))
      assert :ok == Guard.ensure_restore_lock!(d)
      assert File.read!(Guard.lock_path(d)) == before
    end

    assert {:dirty, info} = Guard.inspect_lock(dirty)
    refute Map.has_key?(info, :restoring)
    assert {:faulted, %{source: :kv, message: "io error"}} = Guard.inspect_lock(faulted)
    assert {:corrupt_lock, :truncated} == Guard.inspect_lock(corrupt)
  end

  test "corrupt flush.lock refuses acquire!", %{tmp_dir: dir} do
    File.write!(Guard.lock_path(dir), "garbage")
    assert {:corrupt_lock, :truncated} == Guard.inspect_lock(dir)

    assert_raise Exnode.StorageError, ~r/unreadable\/corrupt/, fn ->
      Guard.acquire!(dir, name: "canonical")
    end
  end

  test "StorageError.raise_and_latch! latches guard and raises", %{tmp_dir: dir} do
    g = Guard.acquire!(dir, name: "canonical")

    capture_log(fn ->
      assert_raise Exnode.StorageError, ~r/boom/, fn ->
        Exnode.StorageError.raise_and_latch!(g, :archive, :bad_checksum, "boom")
      end
    end)

    assert Guard.faulted?(g)
    assert %{source: :archive, reason: :bad_checksum} = Guard.fault_info(g)
    Guard.abandon(g)
  end

  test "pure transition and release decision tables make faulted absorbing" do
    assert Guard.transition(:open, :mark_clean) == :clean_closed
    assert Guard.transition(:open, :clear_clean) == :open
    assert Guard.transition(:open, :latch_fault) == :faulted
    assert Guard.transition(:clean_closed, :mark_clean) == :clean_closed
    assert Guard.transition(:clean_closed, :clear_clean) == :open
    assert Guard.transition(:clean_closed, :latch_fault) == :faulted
    assert Guard.transition(:faulted, :mark_clean) == :faulted
    assert Guard.transition(:faulted, :clear_clean) == :faulted
    assert Guard.transition(:faulted, :latch_fault) == :faulted

    assert Guard.release_decision(:clean_closed) == :release
    assert Guard.release_decision(:open) == {:keep, :unclean}
    assert Guard.release_decision(:faulted) == {:keep, :faulted}
  end

  test "single-word state prevents clear_clean_close! from clearing faulted and detach_on_fault keeps info_tab usable",
       %{tmp_dir: dir} do
    me = self()
    g = Guard.acquire!(dir, name: "canonical", on_fault: fn info -> send(me, {:cb0, info}) end)
    assert Guard.state(g) == :open

    # detach_on_fault must suppress even an on_fault callback passed directly to acquire!/2.
    Guard.detach_on_fault(g)
    # Reattaching after transient restart works without ArgumentError.
    Guard.set_on_fault(g, fn info -> send(me, {:cb2, info}) end)

    Guard.mark_clean_close!(g)
    assert Guard.state(g) == :clean_closed
    Guard.clear_clean_close!(g)
    assert Guard.state(g) == :open

    capture_log(fn ->
      Guard.latch_fault(g, :kv, :eio, "io error")
    end)

    assert_received {:cb2, %{source: :kv}}
    refute_received {:cb0, _}
    assert Guard.state(g) == :faulted

    Guard.clear_clean_close!(g)
    Guard.mark_clean_close!(g)
    assert Guard.state(g) == :faulted
    assert Guard.faulted?(g)
    Guard.abandon(g)
  end

  # --- store.lock -----------------------------------------------------------------

  defp os_locked?(dir) do
    case FileLock.try_lock(Guard.os_lock_path(dir)) do
      {:error, :busy} ->
        true

      {:ok, lock} ->
        FileLock.unlock(lock)
        false
    end
  end

  defp os_alive?(os_pid) do
    {_, status} = System.cmd("kill", ["-0", "#{os_pid}"], stderr_to_stdout: true)
    status == 0
  end

  # Helpers of this test only: its directory is in their command line.
  defp helpers(dir) do
    {out, 0} = System.cmd("ps", ["-A", "-ww", "-o", "args"])
    out |> String.split("\n") |> Enum.filter(&String.contains?(&1, Guard.os_lock_path(dir)))
  end

  test "a live guard refuses a second acquire!, also without the flush.lock", %{tmp_dir: dir} do
    g = Guard.acquire!(dir, name: "canonical")
    path = Guard.os_lock_path(dir)
    before = File.read!(Guard.lock_path(dir))

    err = assert_raise Exnode.StorageError, fn -> Guard.acquire!(dir, name: "canonical") end
    assert err.reason == {:store_in_use, "canonical", path}
    assert err.message =~ "stop the node"
    assert File.read!(Guard.lock_path(dir)) == before

    # The OS lock decides, not the marker.
    File.rm!(Guard.lock_path(dir))
    err = assert_raise Exnode.StorageError, fn -> Guard.acquire!(dir, name: "other") end
    assert err.reason == {:store_in_use, "other", path}
    assert Guard.inspect_lock(dir) == :clean
    Guard.abandon(g)
  end

  test "release_clean! and abandon release store.lock, detach_on_fault keeps it", %{tmp_dir: dir} do
    g = Guard.acquire!(dir, name: "canonical", require_clean_mark: false)
    Guard.detach_on_fault(g)
    assert os_locked?(dir)
    assert :ok == Guard.release_clean!(g)
    refute os_locked?(dir)
    refute os_alive?(g.os_lock.os_pid)
    # Never unlinked.
    assert File.exists?(Guard.os_lock_path(dir))

    # An unclean release gives the OS lock back too.
    g2 = Guard.acquire!(dir, name: "canonical")
    capture_log(fn -> assert {:kept, :unclean} == Guard.release_clean!(g2) end)
    refute os_locked?(dir)

    :ok = Guard.remove_lock_for_restore!(dir)
    g3 = Guard.acquire!(dir, name: "canonical")
    assert :ok == Guard.abandon(g3)
    assert :ok == Guard.abandon(g3)
    refute os_locked?(dir)
    refute os_alive?(g3.os_lock.os_pid)
    assert {:dirty, _} = Guard.inspect_lock(dir)
  end

  test "a second release does not remove the next holder's flush.lock", %{tmp_dir: dir} do
    g = Guard.acquire!(dir, require_clean_mark: false)
    assert :ok == Guard.release_clean!(g)
    g2 = Guard.acquire!(dir)
    capture_log(fn -> assert {:kept, :not_held} == Guard.release_clean!(g) end)
    assert {:dirty, _} = Guard.inspect_lock(dir)
    assert os_locked?(dir)
    Guard.abandon(g2)
  end

  test "a failed acquire! leaves neither a helper nor the lock", %{tmp_dir: dir} do
    Guard.abandon(Guard.acquire!(dir))
    assert_raise Exnode.StorageError, ~r/did not close cleanly/, fn -> Guard.acquire!(dir) end
    assert helpers(dir) == []
    refute os_locked?(dir)

    :ok = Guard.remove_lock_for_restore!(dir)
    File.mkdir!(Guard.lock_path(dir))
    assert_raise Exnode.StorageError, ~r/unreadable/, fn -> Guard.acquire!(dir) end
    assert helpers(dir) == []

    # A throw, as from the crash hook of snapshot_faults.exs.
    assert catch_throw(Guard.with_os_lock!(dir, "canonical", fn _ -> throw(:crash) end)) == :crash
    assert helpers(dir) == []
  end

  test "without a helper program acquire! fails closed", %{tmp_dir: dir} do
    err = assert_raise Exnode.StorageError, fn -> Guard.acquire!(dir, helpers: []) end
    assert err.reason == {:store_lock_failed, "canonical", Guard.os_lock_path(dir), :no_helper}
    assert err.message =~ "install Perl"
    assert File.ls!(dir) == []
  end

  test "check! raises once the helper has died, and flush.lock is left alone", %{tmp_dir: dir} do
    me = self()
    g = Guard.acquire!(dir, on_fault: fn info -> send(me, {:fault, info}) end)
    Guard.mark_clean_close!(g)
    assert helpers(dir) != []
    before = File.read!(Guard.lock_path(dir))

    capture_log(fn ->
      System.cmd("kill", ["-KILL", "#{g.os_lock.os_pid}"])
      assert_receive {:fault, %{reason: :store_lock_lost}}, 5_000

      err = assert_raise Exnode.StorageError, fn -> Guard.check!(g) end
      assert err.reason == {:store_lock_lost, Guard.os_lock_path(dir)}
      assert Guard.faulted?(g)
      assert_raise Exnode.StorageError, fn -> Guard.hold!(g) end

      # Another process may own the store by now.
      Guard.latch_fault(g, :kv, :eio, "io error")
      assert {:kept, :not_held} == Guard.release_clean!(g)
    end)

    assert File.read!(Guard.lock_path(dir)) == before
    refute os_locked?(dir)
  end

  test "a released guard refuses writes but is not faulted", %{tmp_dir: dir} do
    for release <- [:clean, :holder_died] do
      store = Path.join(dir, "#{release}")
      holder = spawn(fn -> Process.sleep(:infinity) end)
      g = Guard.acquire!(store, require_clean_mark: false, holder: holder)
      {:ok, kv} = KV.open(Path.join(store, "index"), guard: g)
      assert :ok == Guard.check!(g)

      if release == :clean do
        assert :ok == Guard.release_clean!(g)
      else
        Process.exit(holder, :kill)
        FileLock.unlock(elem(FileLock.lock_with_retry(Guard.os_lock_path(store)), 1))
      end

      refute Guard.faulted?(g)
      assert_raise Exnode.StorageError, ~r/no longer held/, fn -> Guard.check!(g) end
      assert_raise Exnode.StorageError, ~r/no longer held/, fn -> Guard.hold!(g) end
      assert_raise Exnode.StorageError, ~r/no longer held/, fn -> KV.write(kv, []) end

      # Closed before the release: no compaction runs any more, and it can be opened.
      before = Guard.inspect_lock(store)
      {:ok, again} = KV.open(Path.join(store, "index"), lock_wait_ms: 0)
      KV.close(again)

      # `flush.lock` may be another process's now.
      capture_log(fn -> Guard.latch_fault(g, :kv, :eio, "late error") end)
      assert Guard.inspect_lock(store) == before
    end
  end

  test "KV.open changes nothing once the helper has died", %{tmp_dir: dir} do
    g = Guard.acquire!(dir)
    index = Path.join(dir, "index")

    capture_log(fn ->
      lose_lock!(g.os_lock)
      assert_raise Exnode.StorageError, ~r/no longer held/, fn -> KV.open(index, guard: g) end
    end)

    refute File.exists?(index)
  end

  defp lose_lock!(lock) do
    me = self()
    :ok = FileLock.on_lost(lock, fn -> send(me, :lost) end)
    System.cmd("kill", ["-KILL", "#{lock.os_pid}"])
    assert_receive :lost, 5_000
  end

  test "a restore notices that its lock was lost", %{tmp_dir: dir} do
    capture_log(fn ->
      Guard.with_os_lock!(dir, "canonical", fn lock ->
        assert :ok == Guard.check_os_lock!(lock)
        me = self()
        :ok = FileLock.on_lost(lock, fn -> send(me, :lost) end)
        System.cmd("kill", ["-KILL", "#{lock.os_pid}"])
        assert_receive :lost, 5_000
        assert_raise Exnode.StorageError, ~r/no longer held/, fn -> Guard.check_os_lock!(lock) end
      end)
    end)
  end
end
