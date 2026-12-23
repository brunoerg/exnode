defmodule Exnode.ScriptEngine do
  @moduledoc """
  Behaviour for Bitcoin script verification engines.

  `Exnode.Kernel` (libbitcoinkernel) is the default implementation.
  `Exnode.ScriptEngine.BitcoinScript` is a pure-Elixir alternative and
  `Exnode.ScriptEngine.LibbitcoinSystem` an optional native one. Custom
  implementations (for example a differential wrapper comparing two engines)
  can be plugged in via:

    * the `--script-engine kernel|bitcoin-script|libbitcoin-system` node option,
    * `Exnode.Node` option `:script_engine` (wires `ScriptExec`, `Chain.State`,
      `Mempool`, `Signet`, and peer `CheckBlock` for that node),
    * explicit `:script_engine` options on `ScriptExec`, `Chain.State`,
      `Validation.Connect`, `Validation.Scripts`, `Validation.Signet`,
      `Mempool`, `Mempool.Accept`, and `Mempool.Package`, or
    * application config `config :exnode, script_engine: MyEngine` (fallback
      when no explicit option is passed; defaults to `Exnode.Kernel`).

  ## Contract

  Implementations verify a wire-serialized transaction (`raw_tx`) against the
  ordered list of `{script_pubkey, amount}` spent outputs using the Bitcoin
  Core `btck_ScriptVerificationFlags` bitfield (`Exnode.Kernel.flags/0`).

  Return values follow `Exnode.Validation.Scripts.classify/1`:

    * `:ok` — every input verified cleanly.
    * `{:error, {input_index, :invalid}}` — consensus/script verification
      failure on `input_index`. This is the **only** error treated as proof
      that a block or transaction is invalid.
    * `{:error, {input_index, {:error, status}}}` or `{:error, reason}` —
      local/API error (bad arguments, unsupported flags, unparseable tx, etc.).
      Block validation quarantines the block rather than invalidating headers
      or punishing the peer.

  The engine supplies execution only: callers still select consensus script
  flags and apply all non-script validation rules. Milestone and assume-valid
  policy may intentionally skip execution. `:engine` is the option name on
  `Validation.ScriptExec`; the other entry points above use `:script_engine`.
  """

  @type spent_output :: {script_pubkey :: binary(), amount :: integer()}
  @type input_result :: :ok | :invalid | {:error, atom()}
  @type verify_result ::
          :ok
          | {:error, {non_neg_integer(), :invalid | {:error, atom()}}}
          | {:error, atom()}

  @doc """
  Verifies every input of `raw_tx` against `spent_outputs` under `flags`,
  returning per-input results `{:ok, [input_result]}` or `{:error, reason}`.
  """
  @callback verify_tx(
              raw_tx :: binary(),
              spent_outputs :: [spent_output()],
              flags :: non_neg_integer()
            ) :: {:ok, [input_result()]} | {:error, atom()}

  @doc """
  Verifies every input of `raw_tx` against `spent_outputs` under `flags`,
  folding per-input results into `:ok` or `{:error, {input_index, reason}}`
  (or `{:error, reason}` on an API/input error).
  """
  @callback verify_tx_all(
              raw_tx :: binary(),
              spent_outputs :: [spent_output()],
              flags :: non_neg_integer()
            ) :: verify_result()

  @doc """
  Optional: verifies only inputs `start_idx .. start_idx + count - 1` of
  `raw_tx` (parallel range slices of large transactions), folding results into
  `:ok` or `{:error, {input_index, reason}}` with the **absolute** input
  index. Engines that do not implement it fall back to `verify_tx_all/3`
  (correct, but not range-sliced).
  """
  @callback verify_tx_range_all(
              raw_tx :: binary(),
              spent_outputs :: [spent_output()],
              flags :: non_neg_integer(),
              start_idx :: non_neg_integer(),
              count :: non_neg_integer()
            ) :: verify_result()

  @doc """
  Optional: whether the engine can run in this build, for engines with an
  optional native library. A node does not start with one that cannot.
  """
  @callback available?() :: boolean()

  @optional_callbacks verify_tx_range_all: 5, available?: 0

  @doc """
  Whether `engine` can run: its module loads and its `available?/0`, if
  implemented, returns true.
  """
  @spec available?(module()) :: boolean()
  def available?(engine) do
    Code.ensure_loaded?(engine) and
      (not function_exported?(engine, :available?, 0) or engine.available?())
  end

  @doc """
  Returns the configured default script engine module (application config
  `:exnode, :script_engine`, defaulting to `Exnode.Kernel`).
  """
  @spec default() :: module()
  def default do
    Application.get_env(:exnode, :script_engine) || Exnode.Kernel
  end

  @doc """
  Convenience helper that folds a `verify_tx/3` result into the `verify_tx_all/3`
  shape (`:ok` or `{:error, {input_index, reason}}`), starting the input index
  at 0.
  """
  @spec fold_results({:ok, [input_result()]} | {:error, atom()}) :: verify_result()
  def fold_results(result), do: fold_results(result, 0)

  @doc """
  `fold_results/1` with an explicit first input index, for range-sliced
  verifications (`verify_tx_range_all/5`): error indexes stay absolute.
  """
  @spec fold_results({:ok, [input_result()]} | {:error, atom()}, non_neg_integer()) ::
          verify_result()
  def fold_results({:error, _} = err, _start_idx), do: err

  def fold_results({:ok, results}, start_idx), do: do_fold_results(results, start_idx)

  defp do_fold_results([], _idx), do: :ok
  defp do_fold_results([:ok | rest], idx), do: do_fold_results(rest, idx + 1)
  defp do_fold_results([reason | _], idx), do: {:error, {idx, reason}}

  @doc """
  Resolves the mempool script-verifier fun from `opts`: an explicit `:verify`
  fun wins; otherwise `verify_tx_all/3` is captured from `:script_engine` (or
  `default/0`). Raises `ArgumentError` when both are given — passing both is
  almost certainly a mistake.
  """
  @spec verify_fun(keyword() | map()) ::
          (binary(), [spent_output()], non_neg_integer() -> verify_result())
  def verify_fun(opts) when is_map(opts), do: verify_fun(Map.to_list(opts))

  def verify_fun(opts) when is_list(opts) do
    verify = Keyword.get(opts, :verify)
    engine = Keyword.get(opts, :script_engine)

    if verify && engine do
      raise ArgumentError, "pass either :verify or :script_engine, not both"
    end

    if verify do
      verify
    else
      Function.capture(engine || default(), :verify_tx_all, 3)
    end
  end

  @doc """
  Dispatches a range-slice verification to `engine.verify_tx_range_all/5` when
  the engine implements it, falling back to `engine.verify_tx_all/3` otherwise.

  The fallback verifies the whole transaction, not just the requested slice.
  Normal `Validation.Scripts.chunk_checks/2` therefore coalesces jobs for
  engines without range support, avoiding one full verification per slice.
  This helper remains available for explicit range dispatch.
  """
  @spec verify_tx_range_all(
          module(),
          binary(),
          [spent_output()],
          non_neg_integer(),
          non_neg_integer(),
          non_neg_integer()
        ) :: verify_result()
  def verify_tx_range_all(engine, raw_tx, spent_outputs, flags, start_idx, count) do
    if Code.ensure_loaded?(engine) and function_exported?(engine, :verify_tx_range_all, 5) do
      engine.verify_tx_range_all(raw_tx, spent_outputs, flags, start_idx, count)
    else
      engine.verify_tx_all(raw_tx, spent_outputs, flags)
    end
  end
end
