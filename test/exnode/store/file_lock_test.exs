defmodule Exnode.Store.FileLockTest do
  use ExUnit.Case, async: true
  import ExUnit.CaptureLog
  import Exnode.Test.Wait

  alias Exnode.Store.FileLock
  alias Exnode.Test.Fifo

  @moduletag :tmp_dir

  # The space checks that the path reaches the helper as one argument.
  defp lock_file(dir), do: Path.join(dir, "store file.lock")

  defp os_alive?(os_pid) do
    {_, status} = System.cmd("kill", ["-0", "#{os_pid}"], stderr_to_stdout: true)
    status == 0
  end

  for kind <- [:perl, :python3, :flock] do
    test "#{kind}: acquire, contend with every helper, release", %{tmp_dir: dir} do
      helpers = FileLock.available_helpers()

      # Skipped where the helper is missing (flock(1) on macOS).
      if helper = List.keyfind(helpers, unquote(kind), 0) do
        path = lock_file(dir)
        assert {:ok, lock} = FileLock.try_lock(path, helpers: [helper])
        assert FileLock.held?(lock)
        assert os_alive?(lock.os_pid)

        for other <- helpers,
            do: assert({:error, :busy} == FileLock.try_lock(path, helpers: [other]))

        # Service managers signal the whole process group on stop.
        for sig <- ["TERM", "INT", "HUP"], do: System.cmd("kill", ["-#{sig}", "#{lock.os_pid}"])
        assert {:error, :busy} == FileLock.try_lock(path)
        assert FileLock.held?(lock)

        assert :ok == FileLock.unlock(lock)
        refute os_alive?(lock.os_pid)
        refute FileLock.held?(lock)
        refute FileLock.lost?(lock)
        assert :ok == FileLock.unlock(lock)

        # Free at once, without a retry; the file stays.
        assert File.exists?(path)
        assert {:ok, again} = FileLock.try_lock(path, helpers: [helper])
        FileLock.unlock(again)

        missing = Path.join([dir, "missing", "store.lock"])

        assert {:error, {:helper_exit, status, _}} =
                 FileLock.lock_with_retry(missing, helpers: [helper])

        assert status not in [0, 75]
        refute File.exists?(Path.dirname(missing))
      end
    end
  end

  test "Perl is preferred, and without a working helper nothing is locked", %{tmp_dir: dir} do
    assert [{:perl, _} | _] = FileLock.available_helpers()
    path = lock_file(dir)
    assert {:error, :no_helper} == FileLock.lock_with_retry(path, helpers: [])

    assert {:error, {:helper_start_failed, _, _}} =
             FileLock.lock_with_retry(path, helpers: [{:perl, Path.join(dir, "no-perl")}])

    assert {:error, :no_helper} ==
             with({:ok, _} <- FileLock.try_lock(path, helpers: []), do: :locked)

    refute File.exists?(path)
  end

  test "with_lock releases on return and on throw, and does not run when busy", %{tmp_dir: dir} do
    path = lock_file(dir)

    assert {:ok, {:error, :busy}} == FileLock.with_lock(path, fn -> FileLock.try_lock(path) end)
    assert catch_throw(FileLock.with_lock(path, fn -> throw(:crash) end)) == :crash

    assert {:ok, lock} = FileLock.try_lock(path)
    assert {:error, :busy} == FileLock.with_lock(path, fn -> flunk("ran without the lock") end)
    FileLock.unlock(lock)
  end

  test "lock_with_retry waits for a holder that is about to release", %{tmp_dir: dir} do
    path = lock_file(dir)
    {:ok, lock} = FileLock.try_lock(path)
    parent = self()

    task =
      Task.async(fn ->
        first = FileLock.try_lock(path)
        send(parent, :contending)
        {first, FileLock.lock_with_retry(path, holder: parent)}
      end)

    assert_receive :contending, 5_000
    FileLock.unlock(lock)
    assert {{:error, :busy}, {:ok, second}} = Task.await(task)
    FileLock.unlock(second)
  end

  test "outlives the process that took it, unless holders were given", %{tmp_dir: dir} do
    path = lock_file(dir)
    {:ok, lock} = Task.await(Task.async(fn -> FileLock.try_lock(path) end))
    assert {:error, :busy} == FileLock.try_lock(path)
    # No effect: this lock has no holders.
    Task.await(Task.async(fn -> :ok = FileLock.hold(lock, self()) end))
    assert {:error, :busy} == FileLock.try_lock(path)
    FileLock.unlock(lock)

    [a, b] = for _ <- 1..2, do: spawn(fn -> Process.sleep(:infinity) end)
    {:ok, lock} = FileLock.try_lock(path, holder: a)
    :ok = FileLock.hold(lock, b)
    Process.exit(a, :kill)
    assert {:error, :busy} == FileLock.try_lock(path)
    assert FileLock.held?(lock)

    Process.exit(b, :kill)
    assert {:ok, next} = FileLock.lock_with_retry(path)
    refute FileLock.held?(lock)
    refute FileLock.lost?(lock)
    assert {:error, :not_held} == FileLock.hold(lock, self())
    FileLock.unlock(next)
  end

  # A process that adds itself to the holders, then blocks in a native call.
  defp blocked_holder(lock, fifo) do
    Fifo.make!(fifo)
    me = self()

    pid =
      spawn(fn ->
        :ok = FileLock.hold(lock, self())
        send(me, {:blocking, self()})
        :file.open(fifo, [:read, :raw])
      end)

    assert_receive {:blocking, ^pid}, 5_000
    # In the call by now: nothing reports that from outside.
    Process.sleep(100)
    pid
  end

  defp kill(pid) do
    ref = Process.monitor(pid)
    Process.exit(pid, :kill)
    assert_receive {:DOWN, ^ref, :process, _, :killed}, 5_000
  end

  test "is held while a killed holder is still in a native call", %{tmp_dir: dir} do
    path = lock_file(dir)
    fifo = Path.join(dir, "fifo")
    root = spawn(fn -> Process.sleep(:infinity) end)
    {:ok, lock} = FileLock.try_lock(path, holder: root)
    writer = blocked_holder(lock, fifo)

    kill(root)
    kill(writer)
    Process.sleep(200)
    assert {:error, :busy} == FileLock.try_lock(path)

    Fifo.release(fifo)
    assert {:ok, next} = FileLock.lock_with_retry(path)
    refute FileLock.lost?(lock)
    FileLock.unlock(next)
  end

  test "unlock stops new writes, then waits for the other holders", %{tmp_dir: dir} do
    path = lock_file(dir)
    fifo = Path.join(dir, "fifo")
    root = spawn(fn -> Process.sleep(:infinity) end)
    {:ok, lock} = FileLock.try_lock(path, holder: root)
    :ok = FileLock.hold(lock, self())
    writer = blocked_holder(lock, fifo)
    kill(writer)
    me = self()
    :ok = FileLock.on_release(lock, :db, fn -> send(me, {:closing, FileLock.try_lock(path)}) end)

    unlock = Task.async(fn -> FileLock.unlock(lock) end)
    wait_until(fn -> not FileLock.held?(lock) end)
    assert {:error, :not_held} == FileLock.hold(lock, self())
    assert {:error, :not_held} == FileLock.run_held(lock, fn -> send(me, :ran) end)
    assert {:error, :busy} == FileLock.try_lock(path)
    refute_received {:closing, _}

    # Neither `root` nor this process, both alive, is waited for once it unlocks.
    Fifo.release(fifo)
    assert :ok == FileLock.unlock(lock)
    assert :ok == Task.await(unlock)
    assert_received {:closing, {:error, :busy}}
    refute_received :ran
    assert {:ok, next} = FileLock.try_lock(path)
    FileLock.unlock(next)
  end

  test "release_orphan runs the function of a dead process only", %{tmp_dir: dir} do
    {:ok, lock} = FileLock.try_lock(lock_file(dir))
    me = self()
    :ok = FileLock.on_release(lock, :mine, fn -> send(me, :mine) end)
    Task.await(Task.async(fn -> FileLock.on_release(lock, :dead, fn -> send(me, :dead) end) end))
    wait_until(fn -> FileLock.release_orphan(lock, :dead) && received?(:dead) end)

    :ok = FileLock.release_orphan(lock, :mine)
    refute_received :mine
    FileLock.unlock(lock)
    assert_received :mine
    refute_received :dead
  end

  defp received?(message) do
    receive do
      ^message -> true
    after
      0 -> false
    end
  end

  test "a helper that dies is reported as a lost lock", %{tmp_dir: dir} do
    {:ok, lock} = FileLock.try_lock(lock_file(dir))
    me = self()
    :ok = FileLock.on_lost(lock, fn -> send(me, :lost) end)

    log =
      capture_log(fn ->
        System.cmd("kill", ["-KILL", "#{lock.os_pid}"])
        assert_receive :lost, 5_000
      end)

    assert log =~ "died while the lock was held"
    assert FileLock.lost?(lock)
    refute FileLock.held?(lock)
    assert {:error, :not_held} == FileLock.hold(lock, me)

    # Registered too late: runs at once.
    :ok = FileLock.on_lost(lock, fn -> send(me, :lost_already) end)
    assert_receive :lost_already, 5_000
    assert :ok == FileLock.unlock(lock)
  end

  # A derived store is wiped with its lock file while the lock is held. A helper
  # that had opened the file before then locks a file nobody else can see.
  test "a lock on a file replaced between open and flock is refused", %{tmp_dir: dir} do
    path = lock_file(dir)

    # Perl whose first flock() call finds the file it opened already replaced.
    File.write!(Path.join(dir, "Replace.pm"), ~S"""
    package Replace;
    BEGIN {
      *CORE::GLOBAL::flock = sub (*$) {
        my $p = $ENV{REPLACE_LOCK};
        unlink($p); open(my $new, '>', $p) or die;
        CORE::flock($_[0], $_[1]);
      };
    }
    1;
    """)

    perl = System.find_executable("perl")
    replacing = Path.join(dir, "perl")

    File.write!(replacing, """
    #!/bin/sh
    REPLACE_LOCK='#{path}' exec #{perl} '-I#{dir}' -MReplace "$@"
    """)

    File.chmod!(replacing, 0o755)

    assert {:error, :busy} == FileLock.try_lock(path, helpers: [{:perl, replacing}])
    assert {:ok, lock} = FileLock.try_lock(path)
    FileLock.unlock(lock)
  end

  test "kill -9 of the BEAM frees the lock and ends the helper", %{tmp_dir: dir} do
    path = lock_file(dir)

    code = """
    {:ok, lock} = Exnode.Store.FileLock.try_lock(#{inspect(path)})
    IO.puts("\#{System.pid()} \#{lock.os_pid}")
    Process.sleep(:infinity)
    """

    args = ["-pa", Path.dirname(to_string(:code.which(FileLock))), "-e", code]

    port =
      Port.open({:spawn_executable, System.find_executable("elixir")}, [
        :binary,
        :exit_status,
        {:line, 256},
        {:args, args}
      ])

    assert_receive {^port, {:data, {:eol, line}}}, 30_000
    [beam, helper] = String.split(line)
    assert {:error, :busy} == FileLock.try_lock(path)

    System.cmd("kill", ["-KILL", beam])
    assert {:ok, lock} = FileLock.lock_with_retry(path)
    wait_until(fn -> not os_alive?(helper) end)
    FileLock.unlock(lock)
  end
end
