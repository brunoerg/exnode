defmodule Exnode.ScriptEngine.BitcoinScriptTest do
  @moduledoc """
  `Exnode.ScriptEngine.BitcoinScript` against `Exnode.Kernel`: every Core
  v32.1 `tx_valid.json` / `tx_invalid.json` vector under every subset of the
  kernel flags must give the same per-input results, and a regtest chain must
  connect (and a bad spend be rejected) with the engine wired into
  `Chain.State` and `Mempool`.
  """
  use ExUnit.Case, async: true
  import Bitwise

  alias Exnode.Chain.{Headers, State}
  alias Exnode.{ChainParams, Kernel, Mempool}
  alias Exnode.Codec.Tx
  alias Exnode.Crypto.Hash
  alias Exnode.ScriptEngine.BitcoinScript, as: Engine
  alias Exnode.Store.KV
  alias Exnode.Test.{ScriptAsm, SpendChain}
  alias Exnode.Validation.Scripts

  @moduletag :tmp_dir
  @fixtures Path.expand("../../fixtures/core-v32.1", __DIR__)
  @p ChainParams.get(:regtest)

  defp load(file) do
    Path.join(@fixtures, file)
    |> File.read!()
    |> Jason.decode!()
    |> Enum.filter(&match?([[_ | _] | _], &1))
  end

  defp vectors do
    for file <- ["tx_valid.json", "tx_invalid.json"], [inputs, hex, _flags] <- load(file) do
      {:ok, tx} = hex |> Base.decode16!(case: :mixed) |> Tx.decode_exact()

      prevouts =
        Map.new(inputs, fn [hash, idx, spk | rest] ->
          {{Hash.from_hex(hash), idx &&& 0xFFFFFFFF}, {ScriptAsm.parse(spk), List.first(rest, 0)}}
        end)

      {tx.raw, Enum.map(tx.inputs, &Map.fetch!(prevouts, {&1.prev_hash, &1.prev_index}))}
    end
  end

  defp flag_subsets do
    Enum.reduce(Map.values(Kernel.flags()), [0], fn bit, acc ->
      acc ++ Enum.map(acc, &(&1 ||| bit))
    end)
  end

  @tag timeout: 600_000
  test "agrees with the kernel on every Core tx vector under every flag subset" do
    vectors = vectors()
    subsets = flag_subsets()
    assert length(subsets) == 128

    diffs =
      vectors
      |> Task.async_stream(
        fn {raw, spent} ->
          for flags <- subsets,
              kernel = Kernel.verify_tx(raw, spent, flags),
              ours = Engine.verify_tx(raw, spent, flags),
              kernel != ours do
            {Base.encode16(raw, case: :lower), flags, kernel, ours}
          end
        end,
        timeout: :infinity
      )
      |> Enum.flat_map(fn {:ok, d} -> d end)

    assert diffs == [], "#{length(diffs)} differences: #{inspect(diffs, limit: 12)}"

    verdicts =
      for {raw, spent} <- vectors,
          {:ok, results} <- [Engine.verify_tx(raw, spent, 0)],
          do: results

    assert Enum.any?(List.flatten(verdicts), &(&1 == :ok))
    assert length(vectors) > 200
  end

  describe "arguments" do
    setup do
      coin = {<<1::256>>, 0, 50 * 100_000_000, SpendChain.spk()}
      coin2 = {<<2::256>>, 1, 50 * 100_000_000, SpendChain.spk()}
      tx = SpendChain.spend([coin, coin2], [{100 * 100_000_000 - 1_000, SpendChain.spk()}])
      %{raw: tx.raw, spent: List.duplicate({SpendChain.spk(), 50 * 100_000_000}, 2)}
    end

    test "same argument errors as the kernel", %{raw: raw, spent: spent} do
      witness = Kernel.flags().witness

      for {r, s, f} <- [
            {raw, spent, 1 <<< 1},
            {raw, spent, -1},
            {raw, spent ++ spent, 0},
            {raw, [], 0},
            {raw, [{"x", 1 <<< 63}], 0},
            {raw, [:nope], 0},
            {<<1, 2, 3>>, [], 0},
            {binary_part(raw, 0, byte_size(raw) - 1), spent, 0},
            {raw, spent, witness}
          ] do
        kernel = Kernel.verify_tx(r, s, f)
        assert match?({:error, _}, kernel) or match?({:ok, [{:error, _} | _]}, kernel)
        assert Engine.verify_tx(r, s, f) == kernel
        assert Engine.verify_tx_all(r, s, f) == Kernel.verify_tx_all(r, s, f)
      end
    end

    test "inputs the kernel tolerates are local errors, never :invalid", %{raw: raw, spent: spent} do
      negative = [{SpendChain.spk(), -1}, {SpendChain.spk(), 1}]
      assert {:error, :bad_spent_outputs} = Engine.verify_tx(raw, negative, 0)
      assert {:error, :bad_tx} = Engine.verify_tx(raw <> <<0>>, spent, 0)
    end

    test "ranges match the kernel and keep absolute indexes", %{raw: raw, spent: spent} do
      flags = Kernel.flags_all()
      # Not the script the witness commits to.
      bad = [hd(spent), {SpendChain.spk2(), 50 * 100_000_000}]

      for s <- [spent, bad], {start, count} <- [{0, 2}, {0, 1}, {1, 1}, {2, 0}, {1, 2}, {3, 0}] do
        assert Engine.verify_tx_range(raw, s, flags, start, count) ==
                 Kernel.verify_tx_range(raw, s, flags, start, count)

        assert Engine.verify_tx_range_all(raw, s, flags, start, count) ==
                 Kernel.verify_tx_range_all(raw, s, flags, start, count)
      end

      assert :ok = Engine.verify_tx_all(raw, spent, flags)
      assert {:error, {1, :invalid}} = Engine.verify_tx_range_all(raw, bad, flags, 1, 1)
    end

    test "large transactions are range-sliced like the kernel's" do
      raw = <<>>
      spent = List.duplicate({<<0x51>>, 0}, 200)

      assert Scripts.chunk_checks([{raw, spent}], engine: Engine) ==
               Scripts.chunk_checks([{raw, spent}], engine: Kernel)
    end
  end

  test "Chain.State and Mempool connect a regtest chain with the engine", %{tmp_dir: dir} do
    {bs, _} = SpendChain.build(@p.genesis.header, 113)
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    hs = start_supervised!({Headers, params: @p, kv: kv})

    cs =
      start_supervised!(
        {State,
         params: @p, headers: hs, kv: kv, hot: Path.join(dir, "hot"), script_engine: Engine}
      )

    for b <- bs do
      assert {:ok, _} = Headers.process_headers(hs, [b.header])
      assert {:ok, :connected} = State.submit_block(cs, b)
    end

    mp =
      start_supervised!(
        {Mempool, chain_state: cs, headers: hs, params: @p, script_engine: Engine}
      )

    many = bs |> Enum.at(110) |> Map.fetch!(:txs) |> Enum.at(1)
    out1 = Enum.at(many.outputs, 1)
    coin = {many.txid, 1, out1.value, out1.script_pubkey}

    # The witness script of spk/0 against an output paying spk2/0.
    assert out1.script_pubkey == SpendChain.spk2()

    bad =
      SpendChain.spend(
        [{many.txid, 1, out1.value, SpendChain.spk()}],
        [{out1.value - 1_000, SpendChain.spk()}]
      )

    assert {:error, %{reason: "mempool-script-verify-flag-failed"}} = Mempool.accept(mp, bad)

    good = SpendChain.spend([coin], [{out1.value - 1_000, SpendChain.spk()}])
    assert {:ok, _} = Mempool.accept(mp, good)
  end
end
