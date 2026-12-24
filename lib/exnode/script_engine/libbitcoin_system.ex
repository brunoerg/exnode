defmodule Exnode.ScriptEngine.LibbitcoinSystem do
  @moduledoc """
  `Exnode.ScriptEngine` backed by libbitcoin-system's script interpreter
  (`native/libbitcoin_nif/libbitcoin_nif.cpp`), as an alternative to
  `Exnode.Kernel` (libbitcoinkernel, which is unrelated to libbitcoin).

  Select it with `--script-engine libbitcoin-system`, the `Exnode.Node` option
  `script_engine: Exnode.ScriptEngine.LibbitcoinSystem`, or
  `config :exnode, script_engine: Exnode.ScriptEngine.LibbitcoinSystem`.

  The NIF is optional: `make libbitcoin` builds the library and the next
  `mix compile` the NIF (README "libbitcoin-system script engine"). Without it
  `available?/0` is false and a node refuses to start with this engine.

  The arguments and results match `Exnode.Kernel`: `flags` is the
  `Exnode.Kernel.flags/0` bitfield (the NIF translates it to libbitcoin's
  rules) and the same argument errors are returned (`:unsupported_flags`,
  `:bad_spent_outputs`, `:bad_tx`, `:input_count_mismatch`, and per input
  `{:error, :invalid_flags_combination}` for WITNESS without P2SH).

  Only a script failure is `:invalid`. libbitcoin's errors about the call
  itself are a local `{:error, reason}` for that input, so they quarantine a
  block instead of invalidating it.
  """

  @behaviour Exnode.ScriptEngine

  import Bitwise

  alias Exnode.{Kernel, ScriptEngine}

  @on_load :load_nif

  @all Kernel.flags_all()
  @int64_min -0x8000000000000000
  @int64_max 0x7FFFFFFFFFFFFFFF

  # Not built is not an error: the module still loads, without its NIFs.
  def load_nif do
    path = :filename.join(:code.priv_dir(:exnode), ~c"native/libbitcoin_nif")

    if File.exists?("#{path}.so"), do: :erlang.load_nif(path, 0), else: :ok
  end

  @doc "Whether the NIF was built and loaded."
  @impl ScriptEngine
  def available?, do: secp256k1_backend() != :none

  @doc """
  The secp256k1 implementation libbitcoin-system was built with: `:external`
  (libsecp256k1), `:native` (libbitcoin's own), or `:none` without the NIF.
  """
  @spec secp256k1_backend() :: :external | :native | :none
  def secp256k1_backend do
    secp256k1_backend_nif()
  rescue
    ErlangError -> :none
  end

  @impl ScriptEngine
  def verify_tx(raw_tx, spent_outputs, flags)
      when is_binary(raw_tx) and is_list(spent_outputs) and is_integer(flags) do
    with :ok <- check_args(spent_outputs, flags) do
      verify_tx_nif(raw_tx, spent_outputs, flags)
    end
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
    with :ok <- check_args(spent_outputs, flags) do
      verify_tx_range_nif(raw_tx, spent_outputs, flags, start_idx, count)
    end
  end

  @impl ScriptEngine
  def verify_tx_range_all(raw_tx, spent_outputs, flags, start_idx, count) do
    raw_tx
    |> verify_tx_range(spent_outputs, flags, start_idx, count)
    |> ScriptEngine.fold_results(start_idx)
  end

  defp check_args(spent_outputs, flags) do
    cond do
      flags < 0 or (flags &&& bnot(@all)) != 0 -> {:error, :unsupported_flags}
      not Enum.all?(spent_outputs, &valid_spent_output?/1) -> {:error, :bad_spent_outputs}
      true -> :ok
    end
  end

  defp valid_spent_output?({spk, amount}) when is_binary(spk) and is_integer(amount),
    do: amount >= @int64_min and amount <= @int64_max

  defp valid_spent_output?(_), do: false

  defp verify_tx_nif(_tx, _spent, _flags), do: :erlang.nif_error(:nif_not_loaded)

  defp verify_tx_range_nif(_tx, _spent, _flags, _start, _count),
    do: :erlang.nif_error(:nif_not_loaded)

  defp secp256k1_backend_nif, do: :erlang.nif_error(:nif_not_loaded)
end
