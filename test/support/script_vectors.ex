defmodule Exnode.Test.ScriptVectors do
  @moduledoc """
  Core's transaction vectors as `Exnode.ScriptEngine` arguments, for comparing
  an engine with `Exnode.Kernel`.
  """
  import Bitwise

  alias Exnode.Codec.{CompactSize, Tx}
  alias Exnode.Crypto.Hash
  alias Exnode.Kernel
  alias Exnode.Test.ScriptAsm

  @fixtures Path.expand("../fixtures/core-v32.1", __DIR__)

  @doc "`{raw_tx, spent_outputs}` of every tx_valid.json and tx_invalid.json vector."
  def tx_vectors do
    for file <- ["tx_valid.json", "tx_invalid.json"], [inputs, hex, _flags] <- load(file) do
      {:ok, tx} = hex |> Base.decode16!(case: :mixed) |> Tx.decode_exact()

      prevouts =
        Map.new(inputs, fn [hash, idx, spk | rest] ->
          {{Hash.from_hex(hash), idx &&& 0xFFFFFFFF}, {ScriptAsm.parse(spk), List.first(rest, 0)}}
        end)

      {tx.raw, Enum.map(tx.inputs, &Map.fetch!(prevouts, {&1.prev_hash, &1.prev_index}))}
    end
  end

  defp load(file) do
    Path.join(@fixtures, file)
    |> File.read!()
    |> Jason.decode!()
    |> Enum.filter(&match?([[_ | _] | _], &1))
  end

  @doc "Every subset of the kernel's flags."
  def flag_subsets do
    Enum.reduce(Map.values(Kernel.flags()), [0], fn bit, acc ->
      acc ++ Enum.map(acc, &(&1 ||| bit))
    end)
  end

  @doc """
  Path of script_assets_test.json (Core's qa-assets repository), found like
  Core's own test does through `DIR_UNIT_TEST_DATA`, or nil.
  """
  def script_assets_path do
    with dir when is_binary(dir) <- System.get_env("DIR_UNIT_TEST_DATA"),
         path = Path.join(dir, "script_assets_test.json"),
         true <- File.exists?(path) do
      path
    else
      _ -> nil
    end
  end

  @doc """
  The script_assets_test.json cases (mostly taproot) as `{raw_tx,
  spent_outputs, flags, input_index, :ok | :invalid}`: each test's tx with the
  scriptSig and witness of its success and failure variants.
  """
  def script_assets(path) do
    for test <- path |> File.read!() |> Jason.decode!(),
        {key, expected} <- [{"success", :ok}, {"failure", :invalid}],
        variant = test[key] do
      spent =
        Enum.map(test["prevouts"], fn hex ->
          <<amount::little-signed-64, rest::binary>> = unhex(hex)
          {spk, ""} = take_var(rest)
          {spk, amount}
        end)

      {with_input(unhex(test["tx"]), test["index"], variant), spent, flags(test["flags"]),
       test["index"], expected}
    end
  end

  defp flags(names) do
    for name <- String.split(names, ",", trim: true), name != "NONE", reduce: 0 do
      acc -> acc ||| Map.fetch!(Kernel.flags(), String.to_existing_atom(String.downcase(name)))
    end
  end

  defp with_input(<<version::binary-4, rest::binary>>, index, variant) do
    # The vectors carry no witness, but may use the segwit serialization.
    rest = with <<0, 1, r::binary>> <- rest, do: r
    {nin, rest} = CompactSize.decode(rest)

    {inputs, rest} =
      Enum.map_reduce(0..(nin - 1), rest, fn i, <<outpoint::binary-36, r::binary>> ->
        {script_sig, <<sequence::binary-4, r::binary>>} = take_var(r)
        script_sig = if i == index, do: unhex(variant["scriptSig"]), else: script_sig
        {[outpoint, var(script_sig), sequence], r}
      end)

    {nout, after_count} = CompactSize.decode(rest)

    outputs_end =
      Enum.reduce(1..nout//1, after_count, fn _, <<_amount::binary-8, r::binary>> ->
        r |> take_var() |> elem(1)
      end)

    outputs = binary_part(rest, 0, byte_size(rest) - byte_size(outputs_end))
    locktime = binary_part(outputs_end, byte_size(outputs_end) - 4, 4)
    body = [CompactSize.encode(nin), inputs, outputs]

    case Enum.map(variant["witness"] || [], &unhex/1) do
      [] ->
        IO.iodata_to_binary([version, body, locktime])

      stack ->
        witnesses =
          for i <- 0..(nin - 1) do
            if i == index,
              do: [CompactSize.encode(length(stack)), Enum.map(stack, &var/1)],
              else: 0
          end

        IO.iodata_to_binary([version, <<0, 1>>, body, witnesses, locktime])
    end
  end

  defp unhex(hex), do: Base.decode16!(hex, case: :mixed)
  defp var(bin), do: [CompactSize.encode(byte_size(bin)), bin]

  defp take_var(bin) do
    {n, rest} = CompactSize.decode(bin)
    <<data::binary-size(^n), rest::binary>> = rest
    {data, rest}
  end
end
