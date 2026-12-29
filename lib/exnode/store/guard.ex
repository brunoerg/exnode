defmodule Exnode.Store.Guard do
  @moduledoc """
  Fail-stop store integrity guard: exclusive OS lock (`store.lock`), clean-close
  lock (`flush.lock`), permanent first-fault latch, and durable POSIX fsync
  helpers.

  Invariants enforced:
  * **One process per store**: an OS lock on `store.lock`
    (`Exnode.Store.FileLock`) is held from before `flush.lock` is first read
    until after it was last written, by an open store and by an offline restore
    alike. The kernel drops it when the process dies. Once it is lost or being
    released, `check!/1` raises and `flush.lock` is not touched any more.
    The file itself is empty and stays in place: unlinking it would let two
    processes lock two different files of that name.
  * **Clean-close gate**: `acquire!/2` refuses to open a store if `flush.lock`
    already exists (unclean shutdown or prior latched storage fault). Before
    any database or segment file is opened for writing, `flush.lock` is
    created, fsynced, and its parent directory is fsynced.
  * **Unambiguous fault latching**: `latch_fault/4` atomically latches the
    first storage or integrity fault (`0 -> 1`, never cleared in-process),
    persists the fault details into `flush.lock`, and invokes `on_fault` once
    so the node stops immediately. Every subsequent `check!/1` raises
    `Exnode.StorageError` (`{:store_faulted, info}`).
  * **Clean release only**: `release_clean!/1` removes `flush.lock` (and
    fsyncs its directory) only when no fault has been latched and the store's
    writers completed a clean close (`clean_close_ready?/1`). On any fault or
    unclean exit, `flush.lock` remains on disk so the store can only be
    restored from a quiescent snapshot or resynced from the network.
  """

  require Logger

  alias Exnode.Store.FileLock

  @lock_filename "flush.lock"
  @os_lock_filename "store.lock"
  @tag "exnode-flush-lock"
  @version 1

  # Single atomic state-machine word (makes faulted + clean_closed unrepresentable):
  #   0 = :open         (active; clean release forbidden until mark_clean_close!)
  #   1 = :clean_closed (primary writer closed cleanly; ready to unlink flush.lock)
  #   2 = :faulted      (absorbing terminal fault state; never cleared in-process)
  @state_open 0
  @state_clean_closed 1
  @state_faulted 2

  defstruct [:dir, :lock_path, :state, :info_tab, :on_fault, :name, :os_lock]

  @type lock_state :: :clean | {:dirty, map()} | {:faulted, map()} | {:corrupt_lock, term()}
  @type guard_state :: :open | :clean_closed | :faulted
  @type guard_event :: :mark_clean | :clear_clean | :latch_fault
  @type release_outcome :: :release | {:keep, :unclean | :faulted}
  @type t :: %__MODULE__{}

  @doc "Every guard state (domain of `transition/2` and `release_decision/1`)."
  @spec states() :: [guard_state()]
  def states, do: [:open, :clean_closed, :faulted]

  @doc "Every guard event (domain of `transition/2`)."
  @spec events() :: [guard_event()]
  def events, do: [:mark_clean, :clear_clean, :latch_fault]

  @doc "Pure state transition table for an acquired guard (`:faulted` is absorbing)."
  @spec transition(guard_state(), guard_event()) :: guard_state()
  def transition(:open, :mark_clean), do: :clean_closed
  def transition(:open, :clear_clean), do: :open
  def transition(:open, :latch_fault), do: :faulted
  def transition(:clean_closed, :mark_clean), do: :clean_closed
  def transition(:clean_closed, :clear_clean), do: :open
  def transition(:clean_closed, :latch_fault), do: :faulted
  def transition(:faulted, :mark_clean), do: :faulted
  def transition(:faulted, :clear_clean), do: :faulted
  def transition(:faulted, :latch_fault), do: :faulted

  @doc "Pure decision table for `release_clean!/1` given current guard state."
  @spec release_decision(guard_state()) :: release_outcome()
  def release_decision(:clean_closed), do: :release
  def release_decision(:open), do: {:keep, :unclean}
  def release_decision(:faulted), do: {:keep, :faulted}

  @doc "Current guard state (`:open | :clean_closed | :faulted`)."
  @spec state(t() | nil) :: guard_state()
  def state(nil), do: :clean_closed
  def state(%__MODULE__{state: state}), do: decode_state(:atomics.get(state, 1))

  defp decode_state(@state_open), do: :open
  defp decode_state(@state_clean_closed), do: :clean_closed
  defp decode_state(@state_faulted), do: :faulted

  defp encode_state(:open), do: @state_open
  defp encode_state(:clean_closed), do: @state_clean_closed
  defp encode_state(:faulted), do: @state_faulted

  @doc "Path of the clean-close lock file inside `dir`."
  def lock_path(dir), do: Path.join(dir, @lock_filename)

  @doc "Path of the file inside `dir` that carries the OS lock."
  def os_lock_path(dir), do: Path.join(dir, @os_lock_filename)

  @doc """
  Takes the OS lock of the store at `dir` (which must exist), waiting about a
  second for a holder that is just exiting.

  Raises `Exnode.StorageError` with reason `{:store_in_use, name, path}` if it
  stays busy, or `{:store_lock_failed, name, path, reason}` if it cannot be taken
  for another reason, such as no helper program being installed.

  Options: `:name` (default `"canonical"`), and `:holder` and `:helpers` of
  `Exnode.Store.FileLock.try_lock/2`.
  """
  @spec acquire_os_lock!(Path.t(), keyword()) :: FileLock.t()
  def acquire_os_lock!(dir, opts \\ []) do
    path = os_lock_path(dir)
    name = Keyword.get(opts, :name, "canonical")

    case FileLock.lock_with_retry(path, Keyword.take(opts, [:holder, :helpers])) do
      {:ok, lock} ->
        lock

      {:error, :busy} ->
        raise Exnode.StorageError,
          source: :store_guard,
          reason: {:store_in_use, name, path},
          message:
            "#{name} store at #{dir} is currently held by a running node or restore " <>
              "(#{path} is locked); stop the node before running restore or starting another one"

      {:error, reason} ->
        detail =
          case reason do
            :no_helper ->
              "no lock helper found; install Perl (or Python 3, or on Linux util-linux flock)"

            _ ->
              inspect(reason)
          end

        raise Exnode.StorageError,
          source: :store_guard,
          reason: {:store_lock_failed, name, path, reason},
          message: "cannot lock #{name} store at #{dir} (#{path}): #{detail}"
    end
  end

  @doc "Releases a lock taken by `acquire_os_lock!/2`. Idempotent."
  @spec release_os_lock(FileLock.t() | nil) :: :ok
  def release_os_lock(nil), do: :ok
  def release_os_lock(lock), do: FileLock.unlock(lock)

  @doc """
  Runs `fun` with the OS lock of the store at `dir`, for offline work on it.
  `fun` gets the lock, for `check_os_lock!/1`. Must not be nested on one `dir`:
  the second lock would conflict with the first.
  """
  @spec with_os_lock!(Path.t(), String.t(), (FileLock.t() -> result)) :: result
        when result: term()
  def with_os_lock!(dir, name, fun) do
    lock = acquire_os_lock!(dir, name: name, holder: self())

    try do
      fun.(lock)
    after
      release_os_lock(lock)
    end
  end

  @doc "Raises `Exnode.StorageError` if `lock` was lost or released."
  @spec check_os_lock!(FileLock.t()) :: :ok
  def check_os_lock!(lock) do
    if not FileLock.held?(lock), do: raise_lock_lost!(lock.path)
    :ok
  end

  @doc """
  Inspects `flush.lock` in `dir` without modifying anything.

  Returns:
  * `:clean` — no `flush.lock` exists
  * `{:dirty, info}` — `flush.lock` exists with an open marker (unclean shutdown)
  * `{:faulted, info}` — `flush.lock` exists with a latched storage fault
  * `{:corrupt_lock, reason}` — `flush.lock` exists but cannot be decoded
  """
  def inspect_lock(dir) do
    path = lock_path(dir)

    case File.read(path) do
      {:error, :enoent} ->
        :clean

      {:error, reason} ->
        {:corrupt_lock, {:read_failed, reason}}

      {:ok, bin} ->
        decode_lock(bin)
    end
  end

  @doc """
  Acquires the clean-close lock for `dir` before opening the store.

  Takes the OS lock first (see `acquire_os_lock!/2`), and gives it back if
  anything after that fails. Refuses with `Exnode.StorageError` if `flush.lock`
  already exists. Creates `dir` if missing, atomically writes and fsyncs `flush.lock` (`O_CREAT | O_EXCL`),
  and fsyncs `dir`.

  Options:
  * `:name` — human-readable store label (default `"canonical"`)
  * `:on_fault` — 1-arity callback invoked once on the first latched fault
  * `:require_clean_mark` — if `true` (default), `release_clean!/1` requires
    `mark_clean_close!/1` to have been called first
  * `:holder` — process the OS lock belongs to: the lock is released once this
    one and all those added with `hold!/2` are dead, so a killed node does not
    keep it. By default only `release_clean!/1` and `abandon/1` release it.
  * `:helpers` — see `Exnode.Store.FileLock.try_lock/2`
  """
  def acquire!(dir, opts \\ []) do
    File.mkdir_p!(dir)
    os_lock = acquire_os_lock!(dir, opts)

    try do
      acquire_locked!(dir, os_lock, opts)
    catch
      kind, reason ->
        release_os_lock(os_lock)
        :erlang.raise(kind, reason, __STACKTRACE__)
    end
  end

  defp acquire_locked!(dir, os_lock, opts) do
    path = lock_path(dir)
    name = Keyword.get(opts, :name, "canonical")

    case inspect_lock(dir) do
      :clean ->
        :ok

      {:dirty, info} ->
        raise Exnode.StorageError,
          source: :store_guard,
          reason: {:dirty_store, name, path, info},
          message:
            "#{name} store at #{dir} did not close cleanly (#{path} present; " <>
              "opened at #{inspect(info[:opened_at])}, os_pid #{inspect(info[:os_pid])}): " <>
              "refusing to open crashed store; run `mix exnode.restore` (or `bin/exnode-restore`) " <>
              "to restore from a snapshot, or resync from the network"

      {:faulted, info} ->
        raise Exnode.StorageError,
          source: :store_guard,
          reason: {:faulted_store, name, path, info},
          message:
            "#{name} store at #{dir} halted after a storage fault (#{path} present: " <>
              "#{inspect(info[:source])} #{inspect(info[:reason])} - #{info[:message]}): " <>
              "local snapshots hard-link immutable SST files on the same volume and share segment files, " <>
              "so `mix exnode.restore --force-from-snapshot` cannot recover from a media fault or corrupted " <>
              "SST/segment data (for media faults, replace failing hardware and resync from the network or " <>
              "restore an independent off-volume backup)"

      {:corrupt_lock, reason} ->
        raise Exnode.StorageError,
          source: :store_guard,
          reason: {:corrupt_lock, name, path, reason},
          message:
            "#{name} store lock #{path} is unreadable/corrupt (#{inspect(reason)}): " <>
              "refusing to open store; restore from snapshot or resync"
    end

    open_info = %{
      status: :open,
      store: name,
      os_pid: System.pid(),
      opened_at: System.os_time(:second)
    }

    write_exclusive_synced!(path, encode_lock(open_info))
    sync_dir!(dir)

    state = :atomics.new(1, signed: false)

    :atomics.put(
      state,
      1,
      if(Keyword.get(opts, :require_clean_mark, true), do: @state_open, else: @state_clean_closed)
    )

    tab = :ets.new(:store_guard_info, [:set, :public, read_concurrency: true])
    on_fault = Keyword.get(opts, :on_fault)
    if is_function(on_fault, 1), do: :ets.insert(tab, {:on_fault, on_fault})

    guard = %__MODULE__{
      dir: dir,
      lock_path: path,
      state: state,
      info_tab: tab,
      on_fault: on_fault,
      name: name,
      os_lock: os_lock
    }

    FileLock.on_lost(os_lock, fn -> notify_fault(guard, lock_lost_info(guard)) end)
    guard
  end

  @doc """
  Keeps the OS lock of a guard acquired with `:holder` for as long as `pid` (by
  default the caller) lives. Every process that writes to the store calls this
  before its first write, so the lock outlives them all when the node is killed.
  Raises if the lock is already gone, so a writer that comes too late cannot start.
  """
  def hold!(guard, pid \\ self())
  def hold!(nil, _pid), do: :ok
  def hold!(%__MODULE__{os_lock: nil}, _pid), do: :ok

  def hold!(%__MODULE__{os_lock: lock}, pid) do
    case FileLock.hold(lock, pid) do
      :ok -> :ok
      {:error, :not_held} -> raise_lock_lost!(lock.path)
    end
  end

  @doc """
  Has `close` run before the OS lock is released, so that the database at `path`
  cannot write (compactions run outside any process) after its owner was killed.
  """
  def close_on_release!(%__MODULE__{os_lock: lock}, path, close) when lock != nil do
    with {:error, :not_held} <- FileLock.on_release(lock, path, close) do
      close.()
      raise_lock_lost!(lock.path)
    end
  end

  def close_on_release!(_guard, _path, _close), do: :ok

  @doc "Closes the database at `path` if the process that opened it under `guard` is dead."
  def close_orphan(%__MODULE__{os_lock: lock}, path) when lock != nil do
    _ = FileLock.release_orphan(lock, path)
    :ok
  end

  def close_orphan(_guard, _path), do: :ok

  @doc "Updates the `on_fault` callback (e.g. once the supervising owner starts)."
  def set_on_fault(%__MODULE__{info_tab: tab} = guard, fun) when is_function(fun, 1) do
    :ets.insert(tab, {:on_fault, fun})
    guard
  end

  @doc """
  Detaches the `on_fault` callback without destroying `info_tab`, touching
  `flush.lock` or releasing the OS lock (used when `Node.Runtime` restarts transiently under a live
  `Exnode.Node` supervisor that will hand this same guard to the new `Runtime`).
  """
  def detach_on_fault(nil), do: :ok

  def detach_on_fault(%__MODULE__{info_tab: tab}) do
    :ets.insert(tab, {:on_fault, nil})
    :ok
  rescue
    ArgumentError -> :ok
  end

  @doc """
  True if a storage fault has been latched on `guard`, or its OS lock was lost.
  A lock that was released is not a fault, although `check!/1` raises.
  """
  def faulted?(nil), do: false

  def faulted?(%__MODULE__{state: state} = guard),
    do: :atomics.get(state, 1) == @state_faulted or os_lock_lost?(guard)

  defp os_lock_lost?(%__MODULE__{os_lock: nil}), do: false
  defp os_lock_lost?(%__MODULE__{os_lock: lock}), do: FileLock.lost?(lock)

  defp lock_lost_info(guard) do
    %{
      status: :faulted,
      store: guard.name,
      source: :store_guard,
      reason: :store_lock_lost,
      message: "the helper holding #{guard.os_lock.path} died"
    }
  end

  @spec raise_lock_lost!(Path.t()) :: no_return()
  defp raise_lock_lost!(path) do
    raise Exnode.StorageError,
      source: :store_guard,
      reason: {:store_lock_lost, path},
      message: "the lock on #{path} is no longer held: another process may use the store"
  end

  @doc "The first latched fault map, or `nil` if none was latched."
  def fault_info(nil), do: nil

  def fault_info(%__MODULE__{info_tab: tab}) do
    case :ets.lookup(tab, :fault) do
      [{:fault, info}] -> info
      [] -> nil
    end
  rescue
    ArgumentError -> nil
  end

  @doc """
  Fast-path pre-operation check. Raises `Exnode.StorageError` if a fault has
  already been latched on `guard` or its OS lock is not held any more (lost, or
  released). A `nil` guard is a no-op (standalone tests).
  """
  def check!(nil), do: :ok

  def check!(%__MODULE__{state: state} = guard) do
    if :atomics.get(state, 1) == @state_faulted do
      info = fault_info(guard)

      raise Exnode.StorageError,
        source: :store_guard,
        reason: {:store_faulted, info},
        latched: true,
        message:
          "#{guard.name} store is halted after latched storage fault: " <>
            if(info,
              do: "#{inspect(info.source)} #{inspect(info.reason)} (#{info.message})",
              else: "unknown"
            )
    end

    if guard.os_lock, do: check_os_lock!(guard.os_lock)
    :ok
  end

  @doc """
  Latches the first storage or integrity fault permanently (monotonic into
  `:faulted`).

  Persists the fault record into `flush.lock` (best-effort atomic overwrite +
  fsync), logs a critical error, and invokes `on_fault` once. Subsequent calls
  are no-ops so the first fault is never masked by cascading errors.
  """
  def latch_fault(nil, _source, _reason, _message), do: :ok

  def latch_fault(%__MODULE__{state: state, info_tab: tab} = guard, source, reason, message) do
    if cas_to_faulted?(state) do
      info = %{
        status: :faulted,
        store: guard.name,
        source: source,
        reason: safe_reason(reason),
        message: to_string(message),
        at: System.os_time(:second),
        os_pid: System.pid()
      }

      try do
        :ets.insert(tab, {:fault, info})
      rescue
        ArgumentError -> :ok
      end

      Logger.critical(
        "STORAGE FAULT LATCHED on #{guard.name} store (#{inspect(source)}): " <>
          "#{inspect(reason)} — #{message}. Stopping store and retaining #{guard.lock_path}."
      )

      # Without the OS lock, `flush.lock` may already belong to another process.
      # Any reader can get here, so the lock's owner writes it.
      persist = fn -> persist_fault_lock(guard.lock_path, info) end
      if guard.os_lock, do: FileLock.run_held(guard.os_lock, persist), else: persist.()
      notify_fault(guard, info)
    end

    :ok
  end

  defp notify_fault(%__MODULE__{info_tab: tab} = guard, info) do
    callback =
      try do
        case :ets.lookup(tab, :on_fault) do
          [{:on_fault, fun}] -> fun
          [] -> guard.on_fault
        end
      rescue
        ArgumentError -> guard.on_fault
      end

    if is_function(callback, 1) do
      try do
        callback.(info)
      catch
        kind, err ->
          Logger.error("store fault callback failed: #{inspect(kind)} #{inspect(err)}")
      end
    end

    :ok
  end

  defp cas_to_faulted?(state) do
    cur_raw = :atomics.get(state, 1)
    cur = decode_state(cur_raw)
    next = transition(cur, :latch_fault)

    if cur == next do
      false
    else
      case :atomics.compare_exchange(state, 1, cur_raw, encode_state(next)) do
        :ok -> true
        _ -> cas_to_faulted?(state)
      end
    end
  end

  @doc "Marks that the primary writer flushed, snapshotted, and closed cleanly."
  def mark_clean_close!(nil), do: :ok

  def mark_clean_close!(%__MODULE__{state: state}) do
    cas_event(state, :mark_clean)
  end

  @doc "Clears the clean-close mark when a writer starts or restarts in-process."
  def clear_clean_close!(nil), do: :ok

  def clear_clean_close!(%__MODULE__{state: state}) do
    cas_event(state, :clear_clean)
  end

  defp cas_event(state, event) do
    cur_raw = :atomics.get(state, 1)
    cur = decode_state(cur_raw)
    next = transition(cur, event)

    if cur == next do
      :ok
    else
      case :atomics.compare_exchange(state, 1, cur_raw, encode_state(next)) do
        :ok -> :ok
        _ -> cas_event(state, event)
      end
    end
  end

  @doc "True if the primary writer completed a clean close with zero latched faults."
  def clean_close_ready?(nil), do: true
  def clean_close_ready?(%__MODULE__{} = guard), do: state(guard) == :clean_closed

  @doc """
  Removes `flush.lock` and fsyncs its parent directory ONLY if no fault was
  latched and `mark_clean_close!/1` was called (when required).

  Returns `:ok` if released cleanly, or `{:kept, reason}` if `flush.lock` was
  intentionally kept on disk. Releases the OS lock last, in either case.
  """
  def release_clean!(nil), do: :ok

  def release_clean!(%__MODULE__{} = guard) do
    try do
      case release_outcome(guard) do
        {:keep, :not_held} ->
          Logger.warning("not touching #{guard.lock_path}: the store's OS lock is not held")
          {:kept, :not_held}

        {:keep, :faulted} ->
          Logger.warning("retaining #{guard.lock_path}: storage fault was latched")
          {:kept, :faulted}

        {:keep, :unclean} ->
          Logger.warning("retaining #{guard.lock_path}: store did not complete clean close")
          {:kept, :unclean}

        :release ->
          case File.rm(guard.lock_path) do
            :ok ->
              sync_dir!(guard.dir)
              :ok

            {:error, :enoent} ->
              :ok

            {:error, reason} ->
              Logger.error("failed to remove #{guard.lock_path}: #{inspect(reason)}")
              {:kept, {:rm_failed, reason}}
          end
      end
    after
      cleanup_tab(guard)
      release_os_lock(guard.os_lock)
    end
  end

  # Without the OS lock (lost, or already released), `flush.lock` may belong to
  # another process.
  defp release_outcome(%__MODULE__{os_lock: lock} = guard) do
    if lock == nil or FileLock.held?(lock),
      do: release_decision(state(guard)),
      else: {:keep, :not_held}
  end

  @doc """
  Frees in-memory guard state and releases the OS lock while intentionally
  retaining `flush.lock` on disk, as a crash does. Idempotent.
  """
  def abandon(%__MODULE__{} = guard) do
    cleanup_tab(guard)
    release_os_lock(guard.os_lock)
  end

  @doc """
  Ensures `flush.lock` is present and fsynced before an offline restore mutates
  `index/` or truncates segments.

  An existing lock (dirty, faulted or corrupt) is left untouched, so a crash
  mid-restore never downgrades `:faulted` to `:dirty`. On a `:clean` store (e.g.
  `restore --force`) an open marker with `restoring: true` is written, so a
  crash mid-restore cannot leave a clean-looking store with a missing `index/`.
  The caller already holds the OS lock.

  Options:
  * `:name` — human-readable store label (default `"canonical"`)
  """
  def ensure_restore_lock!(dir, opts \\ []) do
    case inspect_lock(dir) do
      :clean ->
        File.mkdir_p!(dir)

        info = %{
          status: :open,
          store: Keyword.get(opts, :name, "canonical"),
          restoring: true,
          os_pid: System.pid(),
          opened_at: System.os_time(:second)
        }

        write_exclusive_synced!(lock_path(dir), encode_lock(info))
        sync_dir!(dir)

      _existing ->
        :ok
    end
  end

  @doc "Removes `flush.lock` during explicit restore and fsyncs its directory."
  def remove_lock_for_restore!(dir) do
    path = lock_path(dir)

    case File.rm(path) do
      :ok ->
        :ok

      {:error, :enoent} ->
        :ok

      {:error, reason} ->
        raise Exnode.StorageError,
          source: :store_guard,
          reason: {:rm_lock_failed, path, reason},
          message: "cannot remove #{path} during restore: #{inspect(reason)}"
    end

    sync_dir!(dir)
  end

  # --- durable POSIX filesystem primitives -------------------------------------

  @doc """
  fsyncs directory `dir` (Linux/POSIX read-only directory handle).
  Raises `Exnode.StorageError` on failure (latching `guard` if provided).
  """
  def sync_dir!(dir, guard \\ nil) do
    res =
      case :file.open(String.to_charlist(dir), [:read, :raw, :directory]) do
        {:ok, fd} ->
          try do
            :file.sync(fd)
          after
            :file.close(fd)
          end

        err ->
          err
      end

    case res do
      :ok ->
        :ok

      err ->
        msg =
          "cannot fsync directory #{dir} (#{inspect(err)}): store durability contract violated"

        latch_fault(guard, :fsync_dir, {:fsync_dir, dir, err}, msg)

        raise Exnode.StorageError,
          source: :store_guard,
          reason: {:fsync_dir, dir, err},
          latched: guard != nil,
          message: msg
    end
  end

  @doc """
  Atomically writes `iodata` to `path`: writes to a sibling temporary file,
  fsyncs the file, closes it, renames over `path`, and fsyncs the parent dir.
  If `guard` is provided, a parent-directory fsync failure latches `guard`.
  """
  def write_atomic_synced(path, iodata, guard \\ nil) do
    dir = Path.dirname(path)
    File.mkdir_p!(dir)
    tmp = path <> ".#{:erlang.unique_integer([:positive])}.tmp"

    write_res =
      case :file.open(tmp, [:write, :raw, :binary]) do
        {:ok, fd} ->
          try do
            with :ok <- :file.write(fd, iodata),
                 :ok <- :file.sync(fd) do
              :ok
            end
          after
            :file.close(fd)
          end

        err ->
          err
      end

    with :ok <- write_res,
         :ok <- File.rename(tmp, path) do
      sync_dir!(dir, guard)
      :ok
    else
      err ->
        File.rm(tmp)
        {:error, err}
    end
  end

  # --- lock encoding / decoding ------------------------------------------------

  defp write_exclusive_synced!(path, bin) do
    res =
      case :file.open(path, [:write, :exclusive, :raw, :binary]) do
        {:ok, fd} ->
          try do
            with :ok <- :file.write(fd, bin),
                 :ok <- :file.sync(fd) do
              :ok
            end
          after
            :file.close(fd)
          end

        err ->
          err
      end

    case res do
      :ok ->
        :ok

      {:error, :eexist} ->
        raise Exnode.StorageError,
          source: :store_guard,
          reason: {:lock_exists, path},
          message: "lock #{path} appeared concurrently while opening store"

      err ->
        raise Exnode.StorageError,
          source: :store_guard,
          reason: {:write_lock, path, err},
          message: "cannot create store lock #{path}: #{inspect(err)}"
    end
  end

  defp persist_fault_lock(path, info) do
    case write_atomic_synced(path, encode_lock(info)) do
      :ok ->
        :ok

      {:error, err} ->
        Logger.error("could not update fault marker in #{path}: #{inspect(err)}")
        :ok
    end
  rescue
    e ->
      Logger.error("could not update fault marker in #{path}: #{Exception.message(e)}")
      :ok
  end

  defp encode_lock(map) when is_map(map) do
    body = [@tag, <<@version>>, :erlang.term_to_binary(map)]
    IO.iodata_to_binary([body, Exnode.Crypto.Hash.hash256(body)])
  end

  defp decode_lock(bin) when is_binary(bin) and byte_size(bin) > 32 do
    body = binary_part(bin, 0, byte_size(bin) - 32)
    sum = binary_part(bin, byte_size(bin) - 32, 32)

    if Exnode.Crypto.Hash.hash256(body) != sum do
      {:corrupt_lock, :checksum}
    else
      case body do
        <<@tag, @version, data::binary>> ->
          try do
            case :erlang.binary_to_term(data) do
              %{status: :faulted} = info -> {:faulted, info}
              %{status: :open} = info -> {:dirty, info}
              other -> {:corrupt_lock, {:unexpected_payload, other}}
            end
          rescue
            _ -> {:corrupt_lock, :undecodable}
          end

        _ ->
          {:corrupt_lock, :unknown_format}
      end
    end
  end

  defp decode_lock(_), do: {:corrupt_lock, :truncated}

  # Strip non-serializable or huge terms (like PIDs/refs/stacktraces) when persisting.
  defp safe_reason(reason) when is_atom(reason) or is_binary(reason) or is_number(reason),
    do: reason

  defp safe_reason(reason), do: inspect(reason, limit: 20)

  defp cleanup_tab(%__MODULE__{info_tab: tab}) do
    :ets.delete(tab)
  rescue
    ArgumentError -> :ok
  end
end
