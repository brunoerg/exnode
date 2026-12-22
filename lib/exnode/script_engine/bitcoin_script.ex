defmodule Exnode.ScriptEngine.BitcoinScript do
  @moduledoc """
  `Exnode.ScriptEngine` backed by the pure-Elixir `bitcoin_script` interpreter
  (`BitcoinScript.Verifier`), as an alternative to `Exnode.Kernel`
  (libbitcoinkernel).

  Select it with `--script-engine bitcoin-script`, the `Exnode.Node` option
  `script_engine: Exnode.ScriptEngine.BitcoinScript`, or
  `config :exnode, script_engine: Exnode.ScriptEngine.BitcoinScript`.

  The arguments and results match `Exnode.Kernel`: `flags` is the
  `Exnode.Kernel.flags/0` bitfield (translated by name, since the two
  libraries number their flags differently) and the same argument errors are
  returned (`:unsupported_flags`, `:bad_spent_outputs`, `:bad_tx`,
  `:input_count_mismatch`, and per input `{:error, :invalid_flags_combination}`
  for WITNESS without P2SH).

  Only a script failure reported by the interpreter is `:invalid`. A verifier
  context error or an exception is a local `{:error, reason}` for that input,
  so a fault in this engine quarantines a block instead of invalidating it.
  Negative spent amounts and bytes after the transaction, which the kernel
  accepts, are `:bad_spent_outputs` and `:bad_tx` here.
  """

  @behaviour Exnode.ScriptEngine

  import Bitwise

  alias Bitcoin.Transaction
  alias Bitcoin.Transaction.{Output, PrecomputedTransactionData, SpentOutputs}
  alias BitcoinScript.Verifier
  alias Exnode.{Kernel, ScriptEngine}

  @flags Kernel.flags()
  @all Kernel.flags_all()
  @p2sh @flags.p2sh
  @witness @flags.witness

  # Kernel bitfield => bitcoin_script flag names, for every subset.
  @flag_sets Enum.reduce(@flags, %{0 => MapSet.new()}, fn {name, bit}, acc ->
               Map.merge(
                 acc,
                 Map.new(acc, fn {bits, set} -> {bits ||| bit, MapSet.put(set, name)} end)
               )
             end)

  # Errors about the arguments handed to the verifier, not about the script.
  @context_errors [
    :missing_spent_outputs,
    :invalid_spent_outputs,
    :spent_output_mismatch,
    :invalid_transaction,
    :invalid_spent_output,
    :invalid_input_index,
    :invalid_flags,
    :invalid_options,
    :missing_verification_flags,
    :invalid_precomputed_data,
    :precomputed_tx_mismatch,
    :precomputed_spent_outputs_mismatch
  ]

  @impl ScriptEngine
  def verify_tx(raw_tx, spent_outputs, flags)
      when is_binary(raw_tx) and is_list(spent_outputs) and is_integer(flags) do
    verify(raw_tx, spent_outputs, flags, 0, :all)
  end

  @impl ScriptEngine
  def verify_tx_all(raw_tx, spent_outputs, flags) do
    raw_tx
    |> verify_tx(spent_outputs, flags)
    |> ScriptEngine.fold_results()
  end

  @doc """
  Verifies inputs `start_idx .. start_idx + count - 1` of `raw_tx`, returning
  per-input results like `verify_tx/3`.
  """
  @spec verify_tx_range(
          binary(),
          [ScriptEngine.spent_output()],
          non_neg_integer(),
          non_neg_integer(),
          non_neg_integer()
        ) :: {:ok, [ScriptEngine.input_result()]} | {:error, atom()}
  def verify_tx_range(raw_tx, spent_outputs, flags, start_idx, count)
      when is_binary(raw_tx) and is_list(spent_outputs) and is_integer(flags) and
             is_integer(start_idx) and start_idx >= 0 and is_integer(count) and count >= 0 do
    verify(raw_tx, spent_outputs, flags, start_idx, count)
  end

  @impl ScriptEngine
  def verify_tx_range_all(raw_tx, spent_outputs, flags, start_idx, count) do
    raw_tx
    |> verify_tx_range(spent_outputs, flags, start_idx, count)
    |> ScriptEngine.fold_results(start_idx)
  end

  defp verify(raw_tx, spent_outputs, flags, start_idx, count) do
    with :ok <- check_flags(flags),
         {:ok, outputs} <- to_outputs(spent_outputs, []),
         {:ok, tx} <- parse(raw_tx),
         n = length(tx.inputs),
         count = if(count == :all, do: n, else: count),
         :ok <- check_range(n, length(outputs), start_idx, count) do
      if (flags &&& @witness) != 0 and (flags &&& @p2sh) == 0 do
        {:ok, List.duplicate({:error, :invalid_flags_combination}, count)}
      else
        verify_inputs(tx, outputs, flag_names(flags), start_idx, count)
      end
    end
  end

  defp check_flags(flags) when flags < 0 or (flags &&& bnot(@all)) != 0,
    do: {:error, :unsupported_flags}

  defp check_flags(_flags), do: :ok

  defp to_outputs([], acc), do: {:ok, Enum.reverse(acc)}

  defp to_outputs([{spk, amount} | rest], acc)
       when is_binary(spk) and is_integer(amount) and amount >= 0 and
              amount <= 0x7FFFFFFFFFFFFFFF,
       do: to_outputs(rest, [%Output{value: amount, script_pubkey: spk} | acc])

  defp to_outputs(_, _acc), do: {:error, :bad_spent_outputs}

  defp parse(raw_tx) do
    case Transaction.parse(raw_tx) do
      {:ok, tx} -> {:ok, tx}
      _ -> {:error, :bad_tx}
    end
  end

  defp check_range(n, n, start_idx, count) when start_idx <= n and count <= n - start_idx,
    do: :ok

  defp check_range(_n, _spent, _start_idx, _count), do: {:error, :input_count_mismatch}

  defp verify_inputs(_tx, _outputs, _flags, _start_idx, 0), do: {:ok, []}

  defp verify_inputs(tx, outputs, flags, start_idx, count) do
    with {:ok, spent} <- SpentOutputs.new(tx, outputs),
         {:ok, txdata} <- PrecomputedTransactionData.new(tx, spent) do
      opts = [flags: flags, spent_outputs: spent, precomputed: txdata]

      results =
        outputs
        |> Enum.drop(start_idx)
        |> Enum.take(count)
        |> Enum.with_index(start_idx)
        |> Enum.map(fn {output, index} -> verify_input(tx, index, output, opts) end)

      {:ok, results}
    else
      {:error, reason} when is_atom(reason) -> {:error, reason}
      _ -> {:error, :engine_error}
    end
  end

  defp verify_input(tx, index, output, opts) do
    case Verifier.verify_input(tx, index, output, opts) do
      {:ok, stack} when is_list(stack) -> :ok
      {:error, reason} when reason in @context_errors -> {:error, reason}
      {:error, reason} when is_atom(reason) -> :invalid
      _ -> {:error, :invalid_verifier_result}
    end
  rescue
    _ -> {:error, :engine_exception}
  catch
    _, _ -> {:error, :engine_exception}
  end

  defp flag_names(flags), do: Map.fetch!(@flag_sets, flags)
end
