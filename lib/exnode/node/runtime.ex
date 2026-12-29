defmodule Exnode.Node.Runtime do
  @moduledoc """
  Per-node runtime resource owner, `Exnode.Store.Guard` clean-close owner, and
  lock-free handle registry.

  Sits first under `Exnode.Node` (`:rest_for_one`):
  * opens the node's RocksDB stores (`Exnode.Store.KV`: canonical `index/`,
    ephemeral `staging/`, and optional single-writer derived index stores) in
    `init/1` and owns the per-node named ETS handle table (`Handles`,
    `:protected`, `read_concurrency: true`) for lock-free lookups (`:kv`,
    `:staging_kv`, `:filters_kv`, `:scripthash_kv`);
  * stops last, after every writer and reader has stopped:
    1. Erases the node's global `Exnode.Handles` entries so closed KV handles
       and dead ETS tables are not rooted across runs.
    2. Syncs ephemeral `staging/` WAL + directory before releasing `flush.lock`
       so clean shutdown leaves no unsynced WAL behind a missing lock.
    3. Closes every KV handle.
    4. Releases each `flush.lock` (`Guard.release_clean!/1`) ONLY on a clean
       shutdown with zero latched storage faults and clean writer completion. On
       any latched storage fault or abnormal exit, `flush.lock` is retained on
       disk.

  Snapshots are never taken here: each store's sole writer (`Chain.State` for
  canonical `index/`, `Index.BlockFilter` for `derived/filters/`, and
  `Index.Scripthash` for `derived/scripthash/`) takes its own snapshots at true
  quiescent points between batches and on clean shutdown.

  When any process latches a storage fault on a managed `Guard`, `Runtime`
  immediately triggers an asynchronous non-clean stop of the `Exnode.Node`
  supervisor (`{:shutdown, :storage_fault}`) so the node halts without
  restarting writers or committing dirty state.

  Also provides access to the VM-wide `Exnode.Handles` ETS table (owned by
  `Exnode.Node.Handles`, a permanent child under `Exnode.Supervisor`) that maps
  registered component names (`{mod, server}`) to their published lock-free
  handles (`HeaderIndex`, `Chain.View`, `ScriptExec` worker fence pids, index
  `KV` handles) and tracks per-node and application-wide stopping flags.

  Using ETS instead of `:persistent_term` means starting/stopping nodes,
  restarting components, or losing/replacing `ScriptExec` workers never
  triggers a VM-wide global GC.
  """
  use GenServer
  require Logger

  alias Exnode.Store.{Guard, KV}

  @global_table Exnode.Handles

  # --- VM-wide handle registry (owned by Exnode.Node.Handles) -----------------

  defp ensure_global_table do
    case :ets.whereis(@global_table) do
      :undefined ->
        try do
          :ets.new(@global_table, [:named_table, :set, :public, read_concurrency: true])
        rescue
          ArgumentError -> @global_table
        end

      _tid ->
        @global_table
    end
  end

  @doc false
  def put_handle(key, value) do
    ensure_global_table()
    :ets.insert(@global_table, {key, value})
    :ok
  end

  @doc false
  def get_handle(key, default \\ nil) do
    case :ets.lookup(@global_table, key) do
      [{^key, val}] -> val
      [] -> default
    end
  rescue
    ArgumentError -> default
  end

  @doc false
  def delete_handle(key) do
    :ets.delete(@global_table, key)
    :ok
  rescue
    ArgumentError -> :ok
  end

  @doc false
  def mark_app_stopping do
    ensure_global_table()
    :ets.insert(@global_table, {:app_stopping, true})
    :ok
  end

  @doc false
  def app_stopping? do
    case :ets.lookup(@global_table, :app_stopping) do
      [{:app_stopping, true}] -> true
      _ -> false
    end
  rescue
    ArgumentError -> false
  end

  # --- Per-node stopping flag -------------------------------------------------

  @doc """
  Marks node `name` (or `:all` nodes) as stopping. Stored as a single ETS entry
  in `Exnode.Handles` so no `:persistent_term` entry is created or mutated.
  """
  def mark_stopping(:all), do: mark_app_stopping()

  def mark_stopping(node_name) when is_atom(node_name) do
    ensure_global_table()
    :ets.insert(@global_table, {{:stopping, node_name}, true})
    :ok
  end

  @doc false
  def clear_stopping(node_name) when is_atom(node_name) do
    delete_handle({:stopping, node_name})
  end

  @doc "Whether node `name` is stopping (`Exnode.Node.stop/2`, or the application is)."
  def stopping?(node_name) do
    app_stopping?() or node_stopping?(node_name)
  end

  defp node_stopping?(node_name) when is_atom(node_name) do
    case :ets.lookup(@global_table, {:stopping, node_name}) do
      [{{:stopping, ^node_name}, true}] -> true
      _ -> false
    end
  rescue
    ArgumentError -> false
  end

  defp node_stopping?(_), do: false

  # --- Per-node Runtime process & Handles ETS table ---------------------------

  @doc "Named `:protected` ETS table owned by `node_name`'s `Runtime` process."
  def handles_table(node_name \\ Exnode.Node), do: Module.concat(node_name, Handles)

  @doc "Returns the open `%KV{}` handle for `node_name`."
  def kv(node_name \\ Exnode.Node) do
    :ets.lookup_element(handles_table(node_name), :kv, 2)
  end

  @doc "Returns the staging `%KV{}` handle for `node_name`, or `nil` if not split."
  def staging_kv(node_name \\ Exnode.Node) do
    store_kv(node_name, :staging_kv, nil)
  end

  @doc "Returns the block-filter derived `%KV{}` handle for `node_name`, falling back to canonical `:kv`."
  def filters_kv(node_name \\ Exnode.Node) do
    store_kv(node_name, :filters_kv, nil) || kv(node_name)
  end

  @doc "Returns the scripthash derived `%KV{}` handle for `node_name`, falling back to canonical `:kv`."
  def scripthash_kv(node_name \\ Exnode.Node) do
    store_kv(node_name, :scripthash_kv, nil) || kv(node_name)
  end

  @doc "Returns the store `%KV{}` handle stored under `key` for `node_name`, or `default`."
  def store_kv(node_name, key, default \\ nil) do
    case :ets.lookup(handles_table(node_name), key) do
      [{^key, val}] -> val
      [] -> default
    end
  end

  def child_spec(opts) do
    %{
      id: Keyword.get(opts, :id, __MODULE__),
      start: {__MODULE__, :start_link, [opts]},
      # Stops last, after all KV users; erlang-rocksdb close waits for NIF refs.
      shutdown: 60_000
    }
  end

  @doc """
  Starts a node runtime owner.

  Options:
  * `:name` — registered name for this process (optional)
  * `:node_name` — node prefix used to name the `:protected` `Handles` ETS table
    (when omitted, no per-node named table is created)
  * `:kv` — an already-opened `%KV{}` handle (for lightweight test setups), OR
  * `:kv_path` + `:kv_opts` — opens a single RocksDB store in `init/1`, OR
  * `:stores` — list of `{key, path, kv_opts}` store specs to open in `init/1`
    (used by `Exnode.Node` in split-store mode)
  * `:guards` — list of `Exnode.Store.Guard` locks managed by this runtime
  * `:node_pid` — `Exnode.Node` supervisor pid to halt on latched storage fault
  * `:cleanup_keys` — list of global `Exnode.Handles` keys to erase on terminate
  """
  def start_link(opts),
    do: GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    ensure_global_table()

    node_name = Keyword.get(opts, :node_name)
    cleanup_keys = Keyword.get(opts, :cleanup_keys, [])
    guards = opts |> Keyword.get(:guards, []) |> Enum.reject(&is_nil/1)
    owner = self()

    for g <- guards do
      Guard.check!(g)
      Guard.hold!(g)
      Guard.set_on_fault(g, fn info -> send(owner, {:storage_fault, g.name, info}) end)
    end

    first_boot? =
      case Keyword.get(opts, :boot_open) do
        nil -> true
        ref -> :atomics.compare_exchange(ref, 1, 0, 1) == :ok
      end

    store_entries =
      case Keyword.fetch(opts, :stores) do
        {:ok, specs} ->
          for k <- cleanup_keys, do: delete_handle(k)
          open_stores!(specs, guards, first_boot?)

        :error ->
          case Keyword.fetch(opts, :kv) do
            {:ok, %KV{} = kv} ->
              [{:kv, kv}]

            :error ->
              # If a previous Node.Runtime was killed (:kill skips terminate/2),
              # stale global handle entries (BlockFilter, Scripthash, etc.) can
              # still hold references to the old %KV{} and pin the RocksDB LOCK.
              # Clearing them before KV.open/2 lets GC release the old handle.
              for k <- cleanup_keys, do: delete_handle(k)
              path = Keyword.fetch!(opts, :kv_path)
              kv_opts = Keyword.get(opts, :kv_opts, [])
              {:ok, kv} = KV.open(path, kv_opts)
              [{:kv, kv}]
          end
      end

    store_map = Map.new(store_entries)
    kvs = Enum.map(store_entries, &elem(&1, 1))

    table =
      if node_name do
        t =
          :ets.new(handles_table(node_name), [
            :named_table,
            :set,
            :protected,
            read_concurrency: true
          ])

        :ets.insert(t, store_entries)
        t
      end

    {:ok,
     %{
       kv: Map.fetch!(store_map, :kv),
       kvs: kvs,
       guards: guards,
       canonical_guard: Map.fetch!(store_map, :kv).guard,
       node_name: node_name,
       node_pid: Keyword.get(opts, :node_pid),
       staging_kv: Map.get(store_map, :staging_kv),
       table: table,
       cleanup_keys: cleanup_keys,
       fault_triggered: false
     }}
  end

  @impl true
  def handle_info({:storage_fault, store_name, info}, st) do
    if not st.fault_triggered do
      Logger.critical(
        "stopping node immediately after latched storage fault on #{store_name}: #{inspect(info)}"
      )

      if is_pid(st.node_pid) do
        node_pid = st.node_pid

        spawn(fn ->
          try do
            Supervisor.stop(node_pid, {:shutdown, :storage_fault}, 30_000)
          catch
            :exit, _ -> :ok
          end
        end)
      end
    end

    {:noreply, %{st | fault_triggered: true}}
  end

  def handle_info({:EXIT, _, _}, st), do: {:noreply, st}
  def handle_info(_, st), do: {:noreply, st}

  @impl true
  def terminate(reason, st) do
    for k <- st.cleanup_keys, do: delete_handle(k)

    # Clear the stopping flag only on an orderly node stop, never on an
    # in-process Runtime crash/restart (Node.RuntimeTest verifies stopping?
    # survives a Runtime restart).
    permanent_stop? =
      reason in [:normal, :shutdown] or match?({:shutdown, _}, reason) or
        (st.node_name != nil and stopping?(st.node_name))

    if st.node_name != nil and permanent_stop? do
      delete_handle({:stopping, st.node_name})
    end

    orderly_stop? = reason in [:normal, :shutdown, {:shutdown, :storage_fault}]

    # Make `staging/` durable (fsync WAL + dir) BEFORE closing and removing the
    # canonical `flush.lock`, provided canonical itself is healthy.
    staging_synced? =
      if orderly_stop? and st.staging_kv != nil and not Guard.faulted?(st.canonical_guard) do
        try do
          :ok = KV.sync_wal!(st.staging_kv)
          true
        catch
          kind, err ->
            Logger.error(
              "staging clean-close sync failed (retaining flush.lock): #{inspect(kind)} #{inspect(err, limit: 5)}"
            )

            false
        end
      else
        not Guard.faulted?(st.canonical_guard)
      end

    # Always close EVERY KV handle (never short-circuit on an earlier error)
    # and track close success per guard so one failing derived store does not
    # collaterally dirty an unrelated healthy store.
    close_ok_by_guard =
      Enum.reduce(st.kvs, %{}, fn kv, acc ->
        ok? = KV.close(kv) == :ok
        Map.update(acc, kv.guard, ok?, &(&1 and ok?))
      end)

    for g <- st.guards, g != nil do
      guard_close_ok? = Map.get(close_ok_by_guard, g, true)
      staging_ok? = g != st.canonical_guard or staging_synced?

      cond do
        orderly_stop? and not Guard.faulted?(g) and staging_ok? and guard_close_ok? ->
          _ = Guard.release_clean!(g)

        permanent_stop? ->
          Guard.abandon(g)

        true ->
          # Transient Runtime restart under a live Exnode.Node supervisor: keep
          # the guard's info_tab intact so the restarted Runtime can reattach.
          Guard.detach_on_fault(g)
      end
    end

    :ok
  end

  defp open_stores!(specs, guards, first_boot?) do
    specs
    |> Enum.reduce([], fn {key, path, kv_opts}, opened ->
      case KV.open(path, kv_opts) do
        {:ok, kv} ->
          [{key, kv} | opened]

        {:error, reason} ->
          for {_, kv} <- opened, do: KV.close(kv)
          failed_guard = Keyword.get(kv_opts, :guard)

          # Only on initial node boot (before any writer has started) is it
          # safe to release untouched independent guards cleanly. On a
          # transient Runtime restart, another store may still have dirty
          # state, so retain its lock and keep info_tab intact for retries.
          for g <- guards, g != nil and g != failed_guard do
            if first_boot? do
              Guard.mark_clean_close!(g)
              Guard.release_clean!(g)
            else
              Guard.detach_on_fault(g)
            end
          end

          if failed_guard != nil do
            Guard.latch_fault(
              failed_guard,
              :kv,
              {:open, path, reason},
              "cannot open store #{path}: #{inspect(reason)}"
            )

            if first_boot?,
              do: Guard.abandon(failed_guard),
              else: Guard.detach_on_fault(failed_guard)
          end

          raise Exnode.StorageError,
            source: :kv,
            reason: {:open, path, reason},
            latched: failed_guard != nil,
            message: "cannot open store at #{path}: #{inspect(reason)}"
      end
    end)
    |> Enum.reverse()
  end
end
