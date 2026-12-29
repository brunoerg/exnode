defmodule Exnode.Index.Server do
  @moduledoc """
  Shared lifecycle, handle lookup, quiescent snapshot scheduling, and fail-stop
  clean-close helpers for single-writer derived index servers
  (`Exnode.Index.BlockFilter` and `Exnode.Index.Scripthash`).
  """

  require Logger

  alias Exnode.Chain.State, as: ChainState
  alias Exnode.Clock
  alias Exnode.Index.Follower
  alias Exnode.Node.Runtime
  alias Exnode.Store.{Guard, KV, Snapshot}

  @snapshot_interval_ms 60_000

  @doc "Looks up the published `%KV{}` handle for `mod` / `server`, falling back to `GenServer.call(server, :kv)`."
  def kv(mod, server) when is_atom(server) do
    case Runtime.get_handle({mod, server}, nil) do
      nil -> GenServer.call(server, :kv, 5_000)
      kv -> kv
    end
  end

  def kv(_mod, server), do: GenServer.call(server, :kv, 5_000)

  @doc "Initializes store state, clean-close guard, and published ETS handle for a derived index."
  def init_store(mod, opts, runtime_kv_fun) do
    kv =
      case Keyword.fetch(opts, :kv) do
        {:ok, kv} -> kv
        :error -> runtime_kv_fun.(Keyword.fetch!(opts, :node_name))
      end

    store_dir = Keyword.get(opts, :store_dir)
    snapshots? = Keyword.get(opts, :snapshots, true) and store_dir != nil

    # Without `store_dir` too: the index may be written to the canonical store.
    Guard.hold!(kv.guard)

    if store_dir != nil do
      Process.flag(:trap_exit, true)
      Guard.clear_clean_close!(kv.guard)
    end

    if name = opts[:name], do: Runtime.put_handle({mod, name}, kv)

    %{
      kv: kv,
      store_dir: store_dir,
      snapshots: snapshots?,
      chain_state: Keyword.fetch!(opts, :chain_state),
      clock: Keyword.get(opts, :clock),
      waiters: [],
      dirty_since_snap: false,
      last_snap_ms: System.monotonic_time(:millisecond)
    }
  end

  @doc """
  Runs `fun.()` inside a derived-index `:tick`, propagating `Exnode.StorageError`
  and `Exnode.Store.KV.Error` immediately (never swallowing storage/integrity
  faults), treating `:noproc` quietly, and logging unexpected errors once the
  chain view is up.
  """
  def run_tick(label, chain_state, fallback, fun) do
    try do
      fun.()
    rescue
      e in [Exnode.StorageError, Exnode.Store.KV.Error] ->
        reraise e, __STACKTRACE__
    catch
      :exit, {:noproc, _} ->
        fallback

      kind, reason ->
        if ChainState.view(chain_state) != nil do
          Logger.warning("#{label}: #{inspect(kind)} #{inspect(reason, limit: 5)}")
        end

        fallback
    end
  end

  @doc """
  Takes a quiescent snapshot of a derived index between batches once caught up
  (`caught_up? == true`) or after `@snapshot_interval_ms`.
  """
  def maybe_snapshot(%{snapshots: false} = st, _cf, _caught_up?), do: st
  def maybe_snapshot(%{store_dir: nil} = st, _cf, _caught_up?), do: st
  def maybe_snapshot(%{dirty_since_snap: false} = st, _cf, _caught_up?), do: st

  def maybe_snapshot(%{store_dir: dir} = st, cf, caught_up?) do
    now = System.monotonic_time(:millisecond)

    if caught_up? or now - st.last_snap_ms >= @snapshot_interval_ms do
      :ok = KV.sync_wal!(st.kv)
      :ok = Snapshot.take_derived!(st.kv, dir, %{cf: cf, tip: Follower.tip(st.kv, cf)})
      %{st | dirty_since_snap: false, last_snap_ms: now}
    else
      st
    end
  end

  @doc "Queues the pass after one that ended with `result`: at once if there is more to do."
  def schedule_next(_st, :more, _ms), do: send(self(), :tick)
  def schedule_next(st, _result, ms), do: Clock.schedule_tick(st.clock, ms)

  @doc "Runs `pass` (`st -> {result, st}`) until nothing is left, for `Exnode.Clock.tick/2`."
  def run_all(st, pass) do
    case pass.(st) do
      {:more, st} -> run_all(st, pass)
      {_done, st} -> st
    end
  end

  @doc "Handles `{:EXIT, pid, reason}` consistently for derived index servers."
  def handle_exit(reason, st) when reason in [:normal, :shutdown], do: {:noreply, st}
  def handle_exit({:shutdown, _}, st), do: {:noreply, st}
  def handle_exit(reason, st), do: {:stop, reason, st}

  @doc """
  Flushes WAL, snapshots if dirty or missing a snapshot, and marks clean close
  on orderly shutdown when the derived guard has no latched fault.
  """
  def terminate_store(label, cf, reason, %{store_dir: dir} = st) when dir != nil do
    orderly? = reason in [:normal, :shutdown, {:shutdown, :storage_fault}]

    if orderly? and not Guard.faulted?(st.kv.guard) do
      try do
        :ok = KV.sync_wal!(st.kv)

        if Map.get(st, :snapshots, true) do
          current_tip = Follower.tip(st.kv, cf)

          snap_current? =
            case Snapshot.latest_valid(Snapshot.snapshots_dir(dir)) do
              {:ok, _slot, _snap_dir, %{tip: ^current_tip}} -> true
              _ -> false
            end

          if st.dirty_since_snap or not snap_current? do
            :ok = Snapshot.take_derived!(st.kv, dir, %{cf: cf, tip: current_tip})
          end
        end

        Guard.mark_clean_close!(st.kv.guard)
      catch
        kind, err ->
          Logger.warning(
            "#{label} clean close failed (retaining flush.lock): #{inspect(kind)} #{inspect(err, limit: 5)}"
          )
      end
    end

    :ok
  end

  def terminate_store(_label, _cf, _reason, _st), do: :ok
end
