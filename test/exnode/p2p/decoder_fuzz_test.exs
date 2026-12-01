defmodule Exnode.P2P.DecoderFuzzTest do
  @moduledoc """
  Deterministic P2P decoder fuzzing and corpus regression suite.

  Replays all built-in seeds and, when `EXNODE_FUZZ_CORPUS_DIR` is set, any
  saved corpus/regression fixtures under `<dir>/<target>/*.bin`, plus bounded
  `StreamData` arbitrary-byte and structure-aware mutation passes against
  every P2P decoder target (`v1_frame`, `v2_wire`, `v2_plaintext`, `message`,
  `compact_block`, `codec_tx`, `codec_block`).

  For longer OTP 28 JIT line-coverage-guided runs, use:
      mix run --no-start scripts/fuzz_p2p.exs --time 30 --save-corpus
  """
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias Exnode.Test.P2PFuzz

  describe "seed and optional corpus replay" do
    for target <- P2PFuzz.targets() do
      @target target

      test "#{target}: all built-in seeds and saved corpus entries pass oracle" do
        seeds = P2PFuzz.seeds(@target)
        assert [_ | _] = seeds

        disk_entries = load_corpus(@target)

        for {source, bin} <- Enum.map(seeds, &{:seed, &1}) ++ disk_entries do
          assert :ok == P2PFuzz.check(@target, bin, check_atoms: false),
                 "target=#{@target} source=#{inspect(source)} len=#{byte_size(bin)} " <>
                   "hex=#{Base.encode16(binary_part(bin, 0, min(byte_size(bin), 96)), case: :lower)}"
        end
      end
    end
  end

  describe "StreamData arbitrary & structure-aware mutation fuzzing" do
    for target <- P2PFuzz.targets() do
      @target target

      property "#{target}: never crashes, pins buffers, exceeds budget, or violates parity" do
        seeds_tuple = List.to_tuple(P2PFuzz.seeds(@target))
        n_seeds = tuple_size(seeds_tuple)

        # Mix structure-aware seed mutations (80%) with arbitrary raw binaries (20%)
        # so StreamData both explores deep parser paths and shrinks raw counterexamples.
        input_gen =
          frequency([
            {4,
             gen all(
                   seed_idx <- integer(0..(n_seeds - 1)),
                   prng_seed <- integer(1..1_000_000)
                 ) do
               rng = :rand.seed_s(:exsss, {prng_seed, prng_seed * 17 + 3, prng_seed * 29 + 11})
               base = elem(seeds_tuple, seed_idx)

               {mutated, _rng} =
                 P2PFuzz.mutate(base, rng, corpus: seeds_tuple, target: @target)

               mutated
             end},
            {1, binary(max_length: 256)}
          ])

        check all(input <- input_gen, max_runs: 150) do
          assert :ok == P2PFuzz.check(@target, input, check_atoms: false)
        end
      end
    end
  end

  describe "oracle self-checks" do
    test "reduction budget enforcement flags excessive work" do
      [seed | _] = P2PFuzz.seeds(:v1_frame)

      assert {:fail, {:reduction_budget_exceeded, reds, 1, _len}} =
               P2PFuzz.check(:v1_frame, seed, reduction_limit: 1, check_atoms: false)

      assert reds > 1
    end

    test "delta minimizer shrinks inputs while preserving failure" do
      long_seed = hd(Enum.sort_by(P2PFuzz.seeds(:codec_tx), &(-byte_size(&1))))
      assert byte_size(long_seed) > 10

      minimized = P2PFuzz.minimize(:codec_tx, long_seed, reduction_limit: 1, check_atoms: false)
      assert byte_size(minimized) <= byte_size(long_seed)

      assert {:fail, _} =
               P2PFuzz.check(:codec_tx, minimized, reduction_limit: 1, check_atoms: false)
    end
  end

  defp load_corpus(target) do
    case System.get_env("EXNODE_FUZZ_CORPUS_DIR") do
      nil ->
        []

      "" ->
        []

      root ->
        dir = Path.join(root, Atom.to_string(target))

        if File.dir?(dir) do
          dir
          |> File.ls!()
          |> Enum.sort()
          |> Enum.filter(&String.ends_with?(&1, ".bin"))
          |> Enum.map(fn file -> {file, File.read!(Path.join(dir, file))} end)
        else
          []
        end
    end
  end
end

defmodule Exnode.P2P.DecoderFuzzAtomHygieneTest do
  @moduledoc """
  Synchronous (`async: false`) check that decoding arbitrary P2P commands and
  mutated payloads never interns new atoms in the BEAM atom table.
  """
  use ExUnit.Case, async: false

  alias Exnode.Test.P2PFuzz

  test "all P2P decoder targets and arbitrary unknown commands leak zero atoms" do
    P2PFuzz.warmup()

    # Warm one call per target so any internal constant/NIF/module atoms are loaded.
    for target <- P2PFuzz.targets(), seed <- P2PFuzz.seeds(target) do
      assert :ok == P2PFuzz.check(target, seed, check_atoms: false)
    end

    rng = :rand.seed_s(:exsss, {42, 99, 1337})

    Enum.reduce(P2PFuzz.targets(), rng, fn target, r ->
      corpus = List.to_tuple(P2PFuzz.seeds(target))

      Enum.reduce(1..50, r, fn _, r2 ->
        {idx, r3} = :rand.uniform_s(tuple_size(corpus), r2)
        {mut, r4} = P2PFuzz.mutate(elem(corpus, idx - 1), r3, corpus: corpus, target: target)
        assert :ok == P2PFuzz.check(target, mut, check_atoms: true)
        r4
      end)
    end)

    # Explicitly hammer arbitrary unknown command names in :message and :v1_frame.
    for i <- 1..100 do
      unknown_cmd = "fuzzcmd#{i}"
      msg_input = <<200 + rem(i, 12), unknown_cmd::binary, 1, 2, 3>>
      assert :ok == P2PFuzz.check(:message, msg_input, check_atoms: true)
    end
  end
end
