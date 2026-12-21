defmodule Exnode.Validation.Scripts do
  @moduledoc """
  Block script verification. Core v32.1 `CheckInputScripts` / `CScriptCheck`,
  executed by the configured `Exnode.ScriptEngine` (`Exnode.Kernel` by default).

  Every non-coinbase tx of a block is checked with the block's flags, one
  kernel NIF call per tx (the kernel shares its precomputed tx data across
  the tx's inputs). The chain state sends a block's txs in chunks of
  `chunk_size/0` to the node's shared executor (`Exnode.Validation.ScriptExec`);
  `verify_all/3` is the standalone form (callers outside a node; `engine`
  defaults to `Exnode.ScriptEngine.default/0`).

  Outcomes are classified (`classify/1`), because only one of them proves
  anything about the block:
  * `:ok`, every input verified;
  * `{:invalid, reason}`: the kernel ran the script and it failed. This is
    Core's `block-script-verify-flag-failed` (the kernel does not expose the
    ScriptError, so Core's ` (<ScriptErrorString>)` suffix cannot be
    reproduced);
  * `{:local, reason}`: the kernel could not run the check (a status error,
    an argument it rejected, a tx it could not parse that exnode decoded).
    That is our bug or bad local data, never proof that a peer sent an
    invalid block: the chain state quarantines the block (as for a crash)
    instead of marking its header failed or punishing its source.
  """
  alias Exnode.ScriptEngine

  @chunk 32
  @target_inputs 64
  @split_tx_inputs 128

  @doc "Max txs per executor job."
  def chunk_size, do: @chunk

  @doc """
  Groups `checks` (`[{raw_tx, spent}]`) into input-weighted chunks targeting
  `target_inputs` inputs (at most `max_txs` transactions per chunk). Any single
  transaction with more than `split_threshold` inputs is split into parallel
  input-range slices `{raw_tx, spent, start_idx, count}` so large consolidation
  transactions do not create tail stragglers across script workers.

  `:engine` limits that splitting to engines implementing the optional
  `verify_tx_range_all/5` callback. Without it, splitting would run the full
  transaction once per slice, so each oversized check remains a single job.
  """
  def chunk_checks(checks, opts \\ []) do
    target = Keyword.get(opts, :target_inputs, @target_inputs)
    max_txs = Keyword.get(opts, :max_txs, @chunk)

    engine = Keyword.get(opts, :engine) || ScriptEngine.default()

    split_threshold =
      cond do
        Keyword.has_key?(opts, :split_threshold) ->
          Keyword.fetch!(opts, :split_threshold)

        Code.ensure_loaded?(engine) and function_exported?(engine, :verify_tx_range_all, 5) ->
          @split_tx_inputs

        true ->
          nil
      end

    {chunks, cur, _cur_txs, _cur_ins} =
      Enum.reduce(checks, {[], [], 0, 0}, fn {raw, spent} = item,
                                             {chunks, cur, cur_txs, cur_ins} ->
        nin = length(spent)

        cond do
          split_threshold != nil and nin > split_threshold ->
            chunks = if cur == [], do: chunks, else: [Enum.reverse(cur) | chunks]
            slices = split_tx_ranges(raw, spent, nin, target)
            {Enum.reverse(slices, chunks), [], 0, 0}

          cur != [] and (cur_txs >= max_txs or cur_ins + nin > target) ->
            {[Enum.reverse(cur) | chunks], [item], 1, nin}

          true ->
            {chunks, [item | cur], cur_txs + 1, cur_ins + nin}
        end
      end)

    chunks = if cur == [], do: chunks, else: [Enum.reverse(cur) | chunks]
    Enum.reverse(chunks)
  end

  defp split_tx_ranges(raw, spent, nin, step), do: do_split_tx(raw, spent, 0, nin, step, [])

  defp do_split_tx(_raw, _spent, start, nin, _step, acc) when start >= nin, do: Enum.reverse(acc)

  defp do_split_tx(raw, spent, start, nin, step, acc) do
    count = min(step, nin - start)
    do_split_tx(raw, spent, start + count, nin, step, [[{raw, spent, start, count}] | acc])
  end

  @doc """
  Classifies one `Exnode.ScriptEngine.verify_tx_all/3` result. `{:error, {i,
  :invalid}}` is the only script failure; every other error is local.
  """
  def classify(:ok), do: :ok
  def classify({:error, {_i, :invalid}}), do: {:invalid, "block-script-verify-flag-failed"}
  def classify({:error, {i, {:error, status}}}), do: {:local, {:kernel_status, i, status}}
  def classify({:error, reason}), do: {:local, {:kernel_api, reason}}

  @doc """
  Verifies a chunk of `{raw_tx, [{script_pubkey, value}]}` jobs with `flags`
  using `engine` (default `Exnode.ScriptEngine.default/0`). Range-sliced jobs
  `{raw_tx, spent, start_idx, count}` (from `chunk_checks/2` splitting large
  transactions) go through `ScriptEngine.verify_tx_range_all/6`, which uses
  the engine's optional `verify_tx_range_all/5` or falls back to whole-transaction
  `verify_tx_all/3` for direct range dispatch.
  The first proven failure stops the chunk; a local error is remembered
  but the chunk continues, since a later tx may still prove the block
  invalid (proof outranks a local error). Returns `:ok`, `{:invalid, r}` or
  `{:local, r}`.
  """
  def check_chunk(checks, flags, engine \\ ScriptEngine.default()) do
    Enum.reduce_while(checks, :ok, fn item, acc ->
      res =
        case item do
          {raw, spent} ->
            engine.verify_tx_all(raw, spent, flags)

          {raw, spent, start, count} ->
            ScriptEngine.verify_tx_range_all(engine, raw, spent, flags, start, count)
        end

      case classify(res) do
        :ok -> {:cont, acc}
        {:invalid, _} = inv -> {:halt, inv}
        {:local, _} = l -> {:cont, if(acc == :ok, do: l, else: acc)}
      end
    end)
  end

  @doc """
  Combines chunk outcomes of one block: any proven failure wins, then any
  local error (or crash), else `:ok`.
  """
  def combine(outcomes) do
    cond do
      inv = Enum.find(outcomes, &match?({:invalid, _}, &1)) -> inv
      loc = Enum.find(outcomes, &(&1 != :ok)) -> loc
      true -> :ok
    end
  end

  defmodule LocalError do
    @moduledoc "A kernel API/status error: the check could not run (not a consensus failure)."
    defexception [:reason]
    @impl true
    def message(%{reason: r}), do: "script check could not run: #{inspect(r)}"
  end

  @doc """
  Standalone verification (no executor): `:ok` or
  `{:error, {:consensus, "block-script-verify-flag-failed"}}`. A local
  error raises `LocalError`, so a caller's crash containment (quarantine)
  applies instead of a consensus verdict. Runs chunks with
  `Task.async_stream` on the calling node's schedulers; inside a node the
  chain state uses the shared executor instead. Large transactions are split
  into range checks only when `engine` implements the optional range callback.
  """
  def verify_all(checks, flags, engine \\ ScriptEngine.default()) do
    checks
    |> chunk_checks(engine: engine)
    |> Task.async_stream(&check_chunk(&1, flags, engine),
      max_concurrency: System.schedulers_online(),
      ordered: false,
      timeout: :infinity
    )
    |> Enum.map(fn {:ok, r} -> r end)
    |> combine()
    |> case do
      :ok -> :ok
      {:invalid, r} -> {:error, {:consensus, r}}
      {:local, r} -> raise LocalError, reason: r
    end
  end
end
