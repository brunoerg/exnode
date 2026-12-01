defmodule Exnode.P2P.DecoderFuzzTest do
  @moduledoc """
  Deterministic P2P decoder fuzzing and corpus regression suite powered by `BeamFuzz`.

  Replays all built-in seeds and, when `FUZZ_CORPUS_DIR` or `EXNODE_FUZZ_CORPUS_DIR`
  is set, any saved corpus/regression fixtures under `<dir>/<target>/*.bin`, plus
  bounded `StreamData` arbitrary-byte and structure-aware mutation passes against
  every P2P decoder target.

  For longer OTP 28 JIT line-coverage-guided runs, use:
      mix fuzz --time 30 --save-corpus
      mix fuzz compact_block --time 0 --save-corpus
      mix fuzz.cov compact_block --uncovered
  """
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias BeamFuzz.{Corpus, Minimizer, Mutator, Oracle, Target}
  alias Exnode.Test.P2PFuzz

  describe "seed and optional corpus replay" do
    for target <- P2PFuzz.target_modules() do
      @target target

      test "#{Target.name(target)}: all built-in seeds and saved corpus entries pass oracle" do
        Target.warmup(@target)
        seeds = Target.seeds(@target)
        assert [_ | _] = seeds

        disk_entries = load_corpus(@target)

        for {source, bin} <- Enum.map(seeds, &{:seed, &1}) ++ disk_entries do
          assert :ok == Oracle.check(@target, bin, check_atoms: false),
                 "target=#{Target.name(@target)} source=#{inspect(source)} len=#{byte_size(bin)} " <>
                   "hex=#{Base.encode16(binary_part(bin, 0, min(byte_size(bin), 96)), case: :lower)}"
        end
      end
    end
  end

  describe "StreamData arbitrary & structure-aware mutation fuzzing" do
    for target <- P2PFuzz.target_modules() do
      @target target

      property "#{Target.name(target)}: never crashes, pins buffers, exceeds budget, or violates parity" do
        Target.warmup(@target)
        seeds_tuple = List.to_tuple(Target.seeds(@target))
        n_seeds = tuple_size(seeds_tuple)
        dict_tuple = List.to_tuple(Target.dictionary(@target))
        max_bytes = Target.max_input_bytes(@target)
        repair = Target.repair_fun(@target)
        repair_rate = Target.repair_rate(@target)

        input_gen =
          frequency([
            {4,
             gen all(
                   seed_idx <- integer(0..(n_seeds - 1)),
                   prng_seed <- integer(1..1_000_000)
                 ) do
               rng = Mutator.seed_rng(prng_seed)
               base = elem(seeds_tuple, seed_idx)

               {mutated, _rng} =
                 Mutator.mutate(base, rng,
                   corpus: seeds_tuple,
                   dictionary: dict_tuple,
                   max_bytes: max_bytes,
                   repair: repair,
                   repair_rate: repair_rate
                 )

               mutated
             end},
            {1, binary(max_length: 256)}
          ])

        check all(input <- input_gen, max_runs: 150) do
          assert :ok == Oracle.check(@target, input, check_atoms: false)
        end
      end
    end
  end

  describe "oracle self-checks" do
    test "reduction budget enforcement flags excessive work" do
      [seed | _] = Target.seeds(P2PFuzz.V1Frame)

      assert {:fail, {:reduction_budget_exceeded, %{used: used, budget: budget}}} =
               Oracle.check(P2PFuzz.V1Frame, seed,
                 invariants: [:no_crash, {:reductions, floor: 1, per_byte: 0}],
                 check_atoms: false
               )

      assert used > budget
    end

    test "delta minimizer shrinks inputs while preserving failure" do
      long_seed = hd(Enum.sort_by(Target.seeds(P2PFuzz.CodecTx), &(-byte_size(&1))))
      assert byte_size(long_seed) > 10

      tight = [:no_crash, {:reductions, floor: 1, per_byte: 0}]

      minimized =
        Minimizer.minimize(long_seed, fn cand ->
          Oracle.check(P2PFuzz.CodecTx, cand, invariants: tight, check_atoms: false) != :ok
        end)

      assert byte_size(minimized) <= byte_size(long_seed)

      assert {:fail, _} =
               Oracle.check(P2PFuzz.CodecTx, minimized, invariants: tight, check_atoms: false)
    end
  end

  defp load_corpus(target) do
    case System.get_env("FUZZ_CORPUS_DIR") || System.get_env("EXNODE_FUZZ_CORPUS_DIR") do
      nil -> []
      "" -> []
      root -> Corpus.load_with_paths(root, target)
    end
  end
end

defmodule Exnode.P2P.DecoderFuzzAtomHygieneTest do
  @moduledoc """
  Synchronous (`async: false`) check that decoding arbitrary P2P commands and
  mutated payloads never interns new atoms in the BEAM atom table.
  """
  use ExUnit.Case, async: false

  alias BeamFuzz.{Mutator, Oracle, Target}
  alias Exnode.Test.P2PFuzz

  test "all P2P decoder targets and arbitrary unknown commands leak zero atoms" do
    # Warm one call per target so any internal constant/NIF/module atoms are loaded.
    for target <- P2PFuzz.target_modules() do
      Target.warmup(target)

      for seed <- Target.seeds(target) do
        assert :ok == Oracle.check(target, seed, check_atoms: false)
      end
    end

    rng = Mutator.seed_rng(42)

    Enum.reduce(P2PFuzz.target_modules(), rng, fn target, r ->
      corpus = List.to_tuple(Target.seeds(target))
      dict = List.to_tuple(Target.dictionary(target))
      max_bytes = Target.max_input_bytes(target)
      repair = Target.repair_fun(target)
      repair_rate = Target.repair_rate(target)

      Enum.reduce(1..50, r, fn _, r2 ->
        {idx, r3} = :rand.uniform_s(tuple_size(corpus), r2)

        {mut, r4} =
          Mutator.mutate(elem(corpus, idx - 1), r3,
            corpus: corpus,
            dictionary: dict,
            max_bytes: max_bytes,
            repair: repair,
            repair_rate: repair_rate
          )

        assert :ok == Oracle.check(target, mut, check_atoms: true)
        r4
      end)
    end)

    # Explicitly hammer arbitrary unknown command names in message target.
    for i <- 1..100 do
      unknown_cmd = "fuzzcmd#{i}"
      msg_input = <<200 + rem(i, 12), unknown_cmd::binary, 1, 2, 3>>
      assert :ok == Oracle.check(P2PFuzz.Message, msg_input, check_atoms: true)
    end
  end
end
