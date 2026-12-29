defmodule Exnode.Store.FileLock do
  @moduledoc """
  Exclusive OS file lock (`flock(2)`) held by a small external helper process.

  OTP has no file-locking API, so a helper started through a `Port` takes the
  lock, prints `LOCKED` and then reads its stdin until EOF. The kernel drops the
  lock when the helper exits, and the helper exits when its stdin pipe closes:
  on `unlock/1`, and whenever the BEAM dies, even by `kill -9`.

  Helpers, in order of preference (`available_helpers/0`): Perl, Python 3, and on
  Linux util-linux `flock(1)`. All take the same kernel lock on the same file, so
  processes using different helpers still exclude each other. Without any helper
  the lock cannot be taken (`{:error, :no_helper}`). They ignore `SIGTERM`,
  `SIGINT` and `SIGHUP`: a service manager that signals the whole process group
  must not take the lock away from a node that is still shutting down.

  Each lock has its own owner process, linked to nobody, that opens the port:
  only a port's owner can close it, and a lock is often released by another
  process than the one that took it. The lock is held until `unlock/1` or, if
  `:holder` was given, until every holder (see `hold/2`) is gone.

  A killed process is reported dead (`:DOWN`) while a native call it made, such
  as a RocksDB or file write, still runs. So each holder keeps a token binary on
  its heap, which the VM frees only after that call has returned, and a watcher
  process per holder waits for that too (`watch/3`).

  A release first makes `held?/1` false, so no new write starts, then waits for
  the holders, runs the `on_release/3` functions, and only then lets the lock go.

  Every lock has its own open file description, so taking the same path twice
  conflicts, also within one BEAM.
  """

  require Logger

  @handshake_ms 5_000
  @exit_wait_ms 2_000
  @retries 20
  @retry_ms 50
  @busy_status 75
  # Over 64 bytes, so it is reference-counted. The odd size identifies it.
  @token_bytes 1021

  @held 0
  @released 1
  @lost 2

  # A lock on a file that was unlinked or replaced since it was opened protects
  # nothing: Perl and Python report it as busy, so a retry opens the new file.
  @perl ~S"""
  $| = 1;
  $SIG{$_} = 'IGNORE' for qw(TERM INT HUP);
  my $p = shift @ARGV;
  sysopen(my $f, $p, O_RDWR|O_CREAT, 0600) or do { print "ERROR $!\n"; exit 2 };
  unless (flock($f, LOCK_EX|LOCK_NB)) {
    if ($! == Errno::EWOULDBLOCK() || $! == Errno::EAGAIN()) { print "BUSY\n"; exit 75 }
    print "ERROR $!\n"; exit 2
  }
  my @f = stat($f); my @p = stat($p);
  unless (@f && @p && $f[0] == $p[0] && $f[1] == $p[1]) { print "BUSY\n"; exit 75 }
  print "LOCKED\n";
  while (sysread(STDIN, my $b, 4096)) {}
  exit 0;
  """

  @python ~S"""
  import errno, fcntl, os, signal, sys
  for s in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
      signal.signal(s, signal.SIG_IGN)
  try:
      fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)
      fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
  except OSError as e:
      if e.errno in (errno.EWOULDBLOCK, errno.EAGAIN):
          print("BUSY", flush=True)
          sys.exit(75)
      print("ERROR", e, flush=True)
      sys.exit(2)
  try:
      same = os.path.samestat(os.fstat(fd), os.stat(sys.argv[1]))
  except OSError:
      same = False
  if not same:
      print("BUSY", flush=True)
      sys.exit(75)
  print("LOCKED", flush=True)
  while os.read(0, 4096):
      pass
  """

  # Ignored signals stay ignored across exec, in flock(1) and in cat.
  @flock_sh ~S"""
  trap '' TERM INT HUP
  exec "$1" -x -n -E 75 "$2" /bin/sh -c 'echo LOCKED; exec cat >/dev/null'
  """

  @enforce_keys [:owner, :path, :os_pid, :status]
  defstruct [:owner, :path, :os_pid, :status]

  @type helper :: {:perl | :python3 | :flock, Path.t()}
  @type t :: %__MODULE__{
          owner: pid(),
          path: Path.t(),
          os_pid: non_neg_integer() | nil,
          status: :atomics.atomics_ref()
        }

  @doc "The lock helpers found on this system, preferred first."
  @spec available_helpers() :: [helper()]
  def available_helpers do
    perl = System.find_executable("perl") || existing("/usr/bin/perl")
    python = System.find_executable("python3")
    flock = if linux?(), do: System.find_executable("flock")

    for {kind, exe} <- [perl: perl, python3: python, flock: flock], exe != nil, do: {kind, exe}
  end

  defp existing(path), do: if(File.regular?(path), do: path)
  defp linux?, do: :os.type() == {:unix, :linux}

  @doc """
  Tries once to lock `path`, creating the file (but not its directory) if missing.

  Options:
  * `:holder` — pid the lock belongs to: it is released once this process and
    all those added with `hold/2` are dead. By default only `unlock/1` releases it.
  * `:helpers` — helpers to choose from (default `available_helpers/0`)

  Returns `{:error, :busy}` if the file is locked, `{:error, :no_helper}` if this
  system has no helper, or `{:error, reason}` if the helper failed.
  """
  @spec try_lock(Path.t(), keyword()) :: {:ok, t()} | {:error, :busy | :no_helper | term()}
  def try_lock(path, opts \\ []) do
    # Absolute, so it can neither be read as an option nor depend on the cwd.
    path = Path.expand(path)

    case Keyword.get_lazy(opts, :helpers, &available_helpers/0) do
      [] -> {:error, :no_helper}
      [helper | _] -> path |> start_owner(helper, opts[:holder]) |> hold_own(opts[:holder])
    end
  end

  # The owner watches `:holder` already; this adds the caller's token.
  defp hold_own({:ok, lock} = ok, holder) when holder == self() do
    _ = hold(lock, holder)
    ok
  end

  defp hold_own(result, _holder), do: result

  @doc """
  `try_lock/2`, retried for about a second while the lock is busy: after a crash
  it is free only once the helper has noticed EOF. Other errors are not retried.
  """
  @spec lock_with_retry(Path.t(), keyword()) :: {:ok, t()} | {:error, term()}
  def lock_with_retry(path, opts \\ []), do: lock_with_retry(path, opts, @retries)

  defp lock_with_retry(path, opts, attempts) do
    case try_lock(path, opts) do
      {:error, :busy} when attempts > 1 ->
        pause(@retry_ms)
        lock_with_retry(path, opts, attempts - 1)

      result ->
        result
    end
  end

  @doc """
  Runs `fun` while holding the lock on `path`. Returns `{:ok, result}`, or the
  `lock_with_retry/2` error without running `fun`.
  """
  @spec with_lock(Path.t(), (-> result)) :: {:ok, result} | {:error, term()} when result: term()
  def with_lock(path, fun) do
    with {:ok, lock} <- lock_with_retry(path, holder: self()) do
      try do
        {:ok, fun.()}
      after
        unlock(lock)
      end
    end
  end

  @doc """
  Releases the lock and waits for its helper to exit. Idempotent.

  Waits for the holders other than the caller and the `:holder` option first: a
  writer left over from a killed parent may still be in a write.
  """
  @spec unlock(t()) :: :ok
  def unlock(%__MODULE__{} = lock) do
    _ = call(lock, :unlock)
    Process.delete({__MODULE__, lock.owner})
    :ok
  end

  @doc """
  Adds `pid` to the holders of a lock taken with `:holder` (no effect on a lock
  without one). `{:error, :not_held}` if the lock is already released or lost.

  Only a process that adds itself is also waited for while a native call it was
  killed in still runs.
  """
  @spec hold(t(), pid()) :: :ok | {:error, :not_held}
  def hold(%__MODULE__{} = lock, pid) do
    case call(lock, {:hold, pid}) do
      {:token, token} ->
        if pid == self(), do: Process.put({__MODULE__, lock.owner}, token)
        :ok

      result ->
        result
    end
  end

  @doc """
  Runs `fun` in the owner process before the lock is released, once all holders
  are gone. Replaces the function registered under the same `key`.
  """
  @spec on_release(t(), term(), (-> any())) :: :ok | {:error, :not_held}
  def on_release(%__MODULE__{} = lock, key, fun) when is_function(fun, 0),
    do: call(lock, {:on_release, key, fun})

  @doc "Runs the `on_release/3` function of `key` now if the process that registered it is dead."
  @spec release_orphan(t(), term()) :: :ok | {:error, :not_held}
  def release_orphan(%__MODULE__{} = lock, key), do: call(lock, {:release_orphan, key})

  @doc "Runs `fun` in the owner process, so the lock cannot be released meanwhile."
  @spec run_held(t(), (-> any())) :: :ok | {:error, :not_held}
  def run_held(%__MODULE__{} = lock, fun) when is_function(fun, 0), do: call(lock, {:run, fun})

  @doc "Runs `fun` once, in a new process, if the helper dies while the lock is held."
  @spec on_lost(t(), (-> any())) :: :ok
  def on_lost(%__MODULE__{} = lock, fun) when is_function(fun, 0) do
    if call(lock, {:on_lost, fun}) == {:error, :not_held} and lost?(lock), do: spawn(fun)
    :ok
  end

  @doc "True until the lock is released or lost."
  @spec held?(t()) :: boolean()
  def held?(%__MODULE__{status: status}), do: :atomics.get(status, 1) == @held

  @doc "True if the helper died while the lock was held: another process may have it now."
  @spec lost?(t()) :: boolean()
  def lost?(%__MODULE__{status: status}), do: :atomics.get(status, 1) == @lost

  defp call(%__MODULE__{owner: owner}, request) do
    mon = Process.monitor(owner)
    send(owner, {request, self(), mon})

    receive do
      {^mon, reply} ->
        Process.demonitor(mon, [:flush])
        reply

      {:DOWN, ^mon, :process, _, _} ->
        {:error, :not_held}
    end
  end

  # --- owner process -----------------------------------------------------------

  defp start_owner(path, helper, holder) do
    caller = self()
    ref = make_ref()
    {owner, mon} = spawn_monitor(fn -> owner_init(caller, ref, path, helper, holder) end)

    receive do
      {^ref, result} ->
        Process.demonitor(mon, [:flush])
        send(owner, {:ack, ref})
        result

      {:DOWN, ^mon, :process, _, reason} ->
        {:error, {:owner_exited, reason}}
    end
  end

  defp owner_init(caller, ref, path, helper, holder) do
    Process.flag(:trap_exit, true)
    caller_mon = Process.monitor(caller)

    with {:ok, port} <- open_port(helper, path),
         :ok <- handshake(port, caller_mon, deadline(@handshake_ms), "") do
      os_pid =
        case Port.info(port, :os_pid) do
          {:os_pid, pid} -> pid
          nil -> nil
        end

      st = %{
        port: port,
        os_pid: os_pid,
        path: path,
        status: :atomics.new(1, signed: false),
        root: holder,
        # Watcher => holder.
        holders: if(holder, do: %{watch(holder) => holder}),
        on_release: %{},
        on_lost: nil
      }

      lock = %__MODULE__{owner: self(), path: path, os_pid: os_pid, status: st.status}
      send(caller, {ref, {:ok, lock}})

      # A caller that dies here never got the handle, so nobody could unlock.
      receive do
        {:ack, ^ref} ->
          Process.demonitor(caller_mon, [:flush])
          owner_loop(st)

        {:DOWN, ^caller_mon, :process, _, _} ->
          release(st, [st.root])
      end
    else
      {:error, _} = err -> send(caller, {ref, err})
    end
  end

  defp open_port({kind, exe}, path) do
    {exe, args} = command(kind, exe, path)

    {:ok,
     Port.open({:spawn_executable, exe}, [:binary, :exit_status, {:line, 256}, {:args, args}])}
  rescue
    e -> {:error, {:helper_start_failed, exe, Exception.message(e)}}
  end

  defp command(:perl, exe, path),
    do: {exe, ["-MFcntl=:DEFAULT,:flock", "-MErrno", "-e", @perl, "--", path]}

  defp command(:python3, exe, path), do: {exe, ["-I", "-c", @python, path]}
  defp command(:flock, exe, path), do: {"/bin/sh", ["-c", @flock_sh, "sh", exe, path]}

  defp handshake(port, caller_mon, deadline, output) do
    receive do
      {^port, {:data, {:eol, "LOCKED"}}} ->
        :ok

      {^port, {:data, {_, line}}} ->
        handshake(port, caller_mon, deadline, output <> line)

      {^port, {:exit_status, @busy_status}} ->
        {:error, :busy}

      {^port, {:exit_status, status}} ->
        {:error, {:helper_exit, status, output}}

      {:EXIT, ^port, reason} ->
        {:error, {:helper_exit, reason, output}}

      {:DOWN, ^caller_mon, :process, _, _} ->
        close_port(port)
        {:error, :caller_exited}
    after
      max(0, deadline - now()) ->
        close_port(port)
        {:error, :helper_timeout}
    end
  end

  defp owner_loop(%{port: port} = st) do
    receive do
      {:unlock, from, ref} ->
        release(st, [from, st.root])
        send(from, {ref, :ok})

      {{:hold, _pid}, from, ref} when st.holders == nil ->
        send(from, {ref, :ok})
        owner_loop(st)

      {{:hold, pid}, from, ref} ->
        # The watcher replies.
        owner_loop(put_in(st.holders[watch(pid, from, ref)], pid))

      {{:on_release, key, fun}, from, ref} ->
        send(from, {ref, :ok})
        owner_loop(put_in(st.on_release[key], {from, fun}))

      {{:release_orphan, key}, from, ref} ->
        st =
          case st.on_release do
            %{^key => {pid, fun}} ->
              if Process.alive?(pid) do
                st
              else
                run(fun)
                %{st | on_release: Map.delete(st.on_release, key)}
              end

            _ ->
              st
          end

        send(from, {ref, :ok})
        owner_loop(st)

      {{:run, fun}, from, ref} ->
        run(fun)
        send(from, {ref, :ok})
        owner_loop(st)

      {{:on_lost, fun}, from, ref} ->
        send(from, {ref, :ok})
        owner_loop(%{st | on_lost: fun})

      {:gone, watcher} ->
        st = %{st | holders: Map.delete(st.holders, watcher)}
        if st.holders == %{}, do: release(st, []), else: owner_loop(st)

      {^port, {:exit_status, status}} ->
        lost(st, {:exit_status, status})

      {:EXIT, ^port, reason} ->
        lost(st, reason)

      _ ->
        owner_loop(st)
    end
  end

  # `except`: holders not to wait for.
  defp release(st, except) do
    :atomics.put(st.status, 1, @released)
    await_holders(st.holders || %{}, except)
    for {_key, {_pid, fun}} <- st.on_release, do: run(fun)
    # `File.rename/2`, `File.rm/1` and others run in the file server: this call
    # returns after those a killed holder had already sent.
    _ = :file.get_cwd()
    close_port(st.port)

    if not await_exit(st.os_pid, deadline(@exit_wait_ms)),
      do: Logger.warning("lock helper #{st.os_pid} for #{st.path} is still running after EOF")

    :ok
  end

  defp await_holders(holders, except) do
    if not Enum.all?(holders, fn {_watcher, pid} -> pid in except end) do
      receive do
        {:gone, watcher} ->
          await_holders(Map.delete(holders, watcher), except)

        # Answered when this process exits. Its caller cannot be waited for.
        {:unlock, from, _ref} ->
          await_holders(holders, [from | except])

        {_request, from, ref} when is_pid(from) and is_reference(ref) ->
          send(from, {ref, {:error, :not_held}})
          await_holders(holders, except)
      end
    end
  end

  # Sends `{:gone, watcher}` to the owner once `pid` is dead and no native call it
  # made is running. If a watcher failed, the lock would stay held.
  defp watch(pid, from \\ nil, ref \\ nil) do
    owner = self()

    spawn(fn ->
      owner_mon = Process.monitor(owner)
      mon = Process.monitor(pid)
      token = :binary.copy(<<0>>, @token_bytes)
      if from, do: send(from, {ref, {:token, token}})

      receive do
        {:DOWN, ^mon, :process, _, _} ->
          await_freed(token)
          send(owner, {:gone, self()})

        {:DOWN, ^owner_mon, :process, _, _} ->
          :ok
      end
    end)
  end

  # The last reference is this process's own once the holder's heap is freed.
  defp await_freed(token) do
    {:binary, binaries} = Process.info(self(), :binary)

    case for({_id, @token_bytes, refs} <- binaries, do: refs) do
      [1] ->
        :ok

      _ ->
        pause(1)
        await_freed(token)
    end
  end

  defp run(fun) do
    fun.()
  catch
    kind, reason ->
      Logger.error("store lock callback failed: " <> Exception.format_banner(kind, reason))
  end

  defp lost(st, reason) do
    :atomics.put(st.status, 1, @lost)

    Logger.critical(
      "lock helper #{st.os_pid} for #{st.path} died while the lock was held (#{inspect(reason)})"
    )

    if st.on_lost, do: spawn(st.on_lost)
    :ok
  end

  defp close_port(port) do
    Port.close(port)
  rescue
    # The helper has already exited.
    ArgumentError -> true
  end

  # A closed port reports no exit status, so look for the process itself.
  defp await_exit(nil, _deadline), do: true

  defp await_exit(os_pid, deadline) do
    cond do
      not os_process_alive?(os_pid) ->
        true

      now() >= deadline ->
        false

      true ->
        pause(2)
        await_exit(os_pid, deadline)
    end
  end

  defp os_process_alive?(os_pid) do
    if File.exists?("/proc/self", [:raw]) do
      File.exists?("/proc/#{os_pid}", [:raw])
    else
      {_, status} = System.cmd("/bin/kill", ["-0", "#{os_pid}"], stderr_to_stdout: true)
      status == 0
    end
  end

  defp pause(ms) do
    receive do
    after
      ms -> :ok
    end
  end

  defp deadline(ms), do: now() + ms
  defp now, do: System.monotonic_time(:millisecond)
end
