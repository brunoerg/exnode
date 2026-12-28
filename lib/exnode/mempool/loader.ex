defmodule Exnode.Mempool.Loader do
  @moduledoc """
  Puts the txs of `mempool.dat` (`Exnode.Mempool.Dump`) back into the mempool
  when the node starts, in the background, and ends (Core: the part of
  `ThreadImport` that calls `LoadMempool`).

  Every tx goes through the normal acceptance with its old entry time. One that
  is expired, was mined meanwhile or is not valid any more is left out. They are
  not announced (peers are told only of the unbroadcast ones, in time).

  Txs are submitted in batches, for their scripts to be checked at once, with
  room left for those of peers. "mempool busy" and "tip-changed" are no
  verdicts: the batch is submitted again. All of it, since the children of such
  a tx failed for the lack of it.

  The mempool watches this process: `Exnode.Mempool.begin_load/1`.

  `import_file/3` does the same with any file, for the RPC `importmempool`.
  """
  use Task, restart: :temporary
  require Logger

  alias Exnode.Mempool
  alias Exnode.Mempool.Dump

  # The mempool takes 128 at once.
  @batch 64
  @no_verdict ["mempool busy", "tip-changed"]
  @retry_ms 100
  @max_retry_ms 1_000

  @doc "`opts`: `:mempool`, and `:clock`, a function that returns unix seconds."
  def start_link(opts), do: Task.start_link(__MODULE__, :run, [opts])

  @doc false
  def run(opts) do
    mempool = Keyword.fetch!(opts, :mempool)

    with {:ok, path, expiry} <- Mempool.begin_load(mempool) do
      now = Keyword.fetch!(opts, :clock).()

      case read(mempool, path, &(&1 > now - expiry && &1)) do
        {:ok, unbroadcast} -> Mempool.end_load(mempool, unbroadcast)
        _missing_or_damaged -> Mempool.end_load(mempool, [])
      end
    end
  end

  @doc """
  Puts the txs of the file `path` into the mempool, in this process. `:ok`, or
  `:error` (logged) if the file is missing or damaged; what came before the
  damage is in the mempool then, as with Core. Options:
    * `:now`: unix seconds
    * `:use_current_time`: the entry times are `:now`, not those of the file
    * `:apply_unbroadcast_set`: take over which txs are still to be broadcast
  """
  # Core: LoadMempool with ImportMempoolOptions
  def import_file(mempool, path, opts) do
    now = Keyword.fetch!(opts, :now)

    entry_time =
      if opts[:use_current_time] do
        fn _ -> now end
      else
        {_, %{expiry: expiry}} = Mempool.fee_info(mempool)
        &(&1 > now - expiry && &1)
      end

    case read(mempool, path, entry_time) do
      {:ok, unbroadcast} ->
        if opts[:apply_unbroadcast_set], do: Mempool.add_unbroadcast(mempool, unbroadcast)
        :ok

      :missing ->
        Logger.warning("could not import #{path}: there is no such file")
        :error

      :error ->
        :error
    end
  end

  # `entry_time`: from the time in the file; false for a tx that is expired.
  defp read(mempool, path, entry_time) do
    counts = %{loaded: 0, known: 0, expired: 0, failed: 0}

    case Dump.read(path, @batch, counts, &load(mempool, &1, entry_time, &2)) do
      :missing ->
        :missing

      {:ok, counts, unbroadcast} ->
        log(counts, unbroadcast)
        {:ok, unbroadcast}

      {:error, reason, counts} ->
        Logger.warning("could not read all of #{path}: #{inspect(reason)}; going on")
        log(counts, [])
        :error
    end
  end

  defp log(counts, unbroadcast) do
    Logger.info(
      "mempool file loaded: #{counts.loaded} txs, #{counts.failed} not accepted, " <>
        "#{counts.expired} expired, #{counts.known} already there, " <>
        "#{length(unbroadcast)} not broadcast yet"
    )
  end

  defp load(mempool, batch, entry_time, counts) do
    kept = for {tx, time} <- batch, time = entry_time.(time), do: {tx, time}
    counts = %{counts | expired: counts.expired + length(batch) - length(kept)}
    submit(mempool, kept, counts, @retry_ms)
  end

  defp submit(mempool, batch, counts, retry_ms) do
    results = Enum.zip(batch, accept_all(mempool, batch))
    {accepted, rest} = Enum.split_with(results, &match?({_, {:ok, _}}, &1))
    counts = %{counts | loaded: counts.loaded + length(accepted)}

    if Enum.any?(rest, fn {_, {:error, e}} -> e.reason in @no_verdict end) do
      # For the mempool to apply the chain state's update, or to do its work.
      receive do
      after
        retry_ms -> :ok
      end

      batch = for {entry, _} <- rest, do: entry
      submit(mempool, batch, counts, min(retry_ms * 2, @max_retry_ms))
    else
      # A peer may have sent it meanwhile.
      known = Enum.count(rest, fn {{tx, _}, _} -> Mempool.has?(mempool, tx.txid) end)
      %{counts | known: counts.known + known, failed: counts.failed + length(rest) - known}
    end
  end

  # In order: a tx waits for those it spends from.
  defp accept_all(mempool, batch) do
    batch
    |> Enum.map(fn {tx, time} ->
      ref = make_ref()

      case Mempool.accept_async(mempool, tx, self(), ref, time: time, announce: false) do
        :ok -> ref
        error -> error
      end
    end)
    |> Enum.map(fn
      ref when is_reference(ref) ->
        receive do: ({^ref, result} -> result)

      error ->
        error
    end)
  end
end
