#!/usr/bin/env elixir
# OTP 28 JIT-accelerated line-coverage-guided fuzzer for exnode's P2P decoders.
#
# Uses `:code.set_coverage_mode(:line_counters)` and in-memory `:line_coverage`
# recompilation from existing BEAM `:debug_info` chunks — zero changes to
# `mix.exs` or compiled artifacts on disk, and near-native JIT throughput.
#
# Usage:
#   mix run --no-start scripts/fuzz_p2p.exs [options]
#
# Options:
#   --target <name>       all (default) or one of: v1_frame, v2_wire, v2_plaintext,
#                         message, compact_block, codec_tx, codec_block
#   --time <seconds>      wall-clock budget per target (default: 5)
#   --max-runs <n>        optional iteration cap per target (0 = unlimited, time-bound)
#   --seed <int>          PRNG seed for reproducible runs (default: random)
#   --corpus <dir>        corpus directory to load (default: $EXNODE_FUZZ_CORPUS_DIR or tmp/fuzz_corpus)
#   --crashes <dir>       directory for minimized crash reproducers (default: tmp/fuzz_crashes)
#   --save-corpus         write coverage-increasing inputs into --corpus/<target>/
#   --max-corpus <n>      max in-memory corpus entries per target (default: 512)

unless Code.ensure_loaded?(Exnode.Test.P2PFuzz) do
  Code.require_file("test/support/p2p_fuzz.ex")
end

defmodule Exnode.FuzzRunner do
  alias Exnode.Test.P2PFuzz

  @switches [
    target: :string,
    time: :integer,
    max_runs: :integer,
    seed: :integer,
    corpus: :string,
    crashes: :string,
    save_corpus: :boolean,
    max_corpus: :integer
  ]

  def main(argv) do
    {opts, _} = OptionParser.parse!(argv, strict: @switches)

    target_opt = Keyword.get(opts, :target, "all")
    time_s = Keyword.get(opts, :time, 5)
    max_runs = Keyword.get(opts, :max_runs, 0)
    seed = Keyword.get_lazy(opts, :seed, fn -> :erlang.phash2({System.os_time(), self()}) end)

    corpus_dir =
      Keyword.get_lazy(opts, :corpus, fn ->
        System.get_env("EXNODE_FUZZ_CORPUS_DIR", "tmp/fuzz_corpus")
      end)

    crashes_dir = Keyword.get(opts, :crashes, "tmp/fuzz_crashes")
    save_corpus? = Keyword.get(opts, :save_corpus, false)
    max_corpus = Keyword.get(opts, :max_corpus, 512)

    targets = parse_targets(target_opt)
    modules = targets |> Enum.flat_map(&P2PFuzz.target_modules/1) |> Enum.uniq()

    instrument_modules!(modules)
    P2PFuzz.warmup()

    IO.puts(
      "P2P coverage-guided fuzzer (OTP #{System.otp_release()} :line_counters, " <>
        "seed=#{seed}, time=#{time_s}s/target, targets=#{Enum.join(targets, ",")})"
    )

    rng = :rand.seed_s(:exsss, {seed, seed * 31 + 7, seed * 127 + 13})

    {results, _rng} =
      Enum.map_reduce(targets, rng, fn target, r ->
        {res, r2} =
          fuzz_target(target, r, %{
            time_ms: time_s * 1_000,
            max_runs: max_runs,
            corpus_dir: corpus_dir,
            crashes_dir: crashes_dir,
            save_corpus?: save_corpus?,
            max_corpus: max_corpus
          })

        {res, r2}
      end)

    crashes = Enum.flat_map(results, & &1.crashes)

    if crashes == [] do
      total_execs = Enum.sum(Enum.map(results, & &1.execs))

      IO.puts(
        "\nOK: #{total_execs} total executions across #{length(targets)} targets, 0 failures."
      )
    else
      IO.puts(
        :stderr,
        "\nFAILED: #{length(crashes)} crash(es) discovered (saved under #{crashes_dir})."
      )

      System.halt(1)
    end
  end

  defp parse_targets("all"), do: P2PFuzz.targets()

  defp parse_targets(name) do
    case Enum.find(P2PFuzz.targets(), &(Atom.to_string(&1) == name)) do
      nil ->
        IO.puts(
          :stderr,
          "Unknown --target #{inspect(name)}; expected all or one of: " <>
            Enum.join(P2PFuzz.targets(), ", ")
        )

        System.halt(2)

      atom ->
        [atom]
    end
  end

  # Recompile each target decoder module in memory with OTP 28 `:line_coverage`
  # and reload it under `:code.set_coverage_mode(:line_counters)`.
  defp instrument_modules!(modules) do
    unless :code.coverage_support() do
      IO.puts(:stderr, "ERROR: Erlang VM does not support native coverage")
      System.halt(2)
    end

    _ = :code.set_coverage_mode(:line_counters)

    for mod <- modules do
      Code.ensure_loaded!(mod)
      {^mod, bin, file} = :code.get_object_code(mod)

      {:ok, {^mod, [{:debug_info, {:debug_info_v1, backend, data}}]}} =
        :beam_lib.chunks(bin, [:debug_info])

      {:ok, forms} = backend.debug_info(:erlang_v1, mod, data, [])
      {:ok, ^mod, cov_bin} = :compile.forms(forms, [:binary, :line_coverage])
      :code.purge(mod)
      :code.delete(mod)
      {:module, ^mod} = :code.load_binary(mod, file, cov_bin)
      :line_counters = :code.get_coverage_mode(mod)
    end
  end

  defp fuzz_target(target, rng, cfg) do
    mods = P2PFuzz.target_modules(target)
    total_lines = count_total_lines(mods)

    disk_seeds = load_disk_corpus(Path.join(cfg.corpus_dir, Atom.to_string(target)))
    initial_seeds = Enum.uniq(P2PFuzz.seeds(target) ++ disk_seeds)

    # Seed evaluation pass: establish initial coverage map and catch immediate failures.
    state = %{
      target: target,
      mods: mods,
      # Map of {mod, line} => max log2 hit-count bucket seen
      cov_buckets: %{},
      # Map of {mod, line} => true (distinct lines hit)
      lines_hit: MapSet.new(),
      corpus: [],
      corpus_hashes: MapSet.new(),
      saved_new: [],
      crashes: [],
      execs: 0
    }

    state =
      Enum.reduce(initial_seeds, state, fn input, st ->
        eval_input(st, input, true, cfg)
      end)

    # Always keep at least one entry in the active corpus so mutation can proceed.
    state =
      if state.corpus == [] do
        %{state | corpus: Enum.take(initial_seeds, 8)}
      else
        state
      end

    t0 = System.monotonic_time(:millisecond)
    deadline = t0 + cfg.time_ms

    {state, rng2} = loop(state, rng, deadline, cfg)
    elapsed_ms = max(System.monotonic_time(:millisecond) - t0, 1)
    rate = round(state.execs * 1_000 / elapsed_ms)
    covered = MapSet.size(state.lines_hit)
    pct = if total_lines > 0, do: Float.round(covered * 100.0 / total_lines, 1), else: 0.0

    if cfg.save_corpus? and state.saved_new != [] do
      save_corpus_entries(Path.join(cfg.corpus_dir, Atom.to_string(target)), state.saved_new)
    end

    IO.puts(
      String.pad_trailing("  #{target}", 16) <>
        " execs=#{String.pad_leading(Integer.to_string(state.execs), 7)}" <>
        " (#{String.pad_leading(Integer.to_string(rate), 6)}/s)" <>
        "  lines=#{covered}/#{total_lines} (#{pct}%)" <>
        "  corpus=#{length(state.corpus)}" <>
        "  crashes=#{length(state.crashes)}"
    )

    {state, rng2}
  end

  defp loop(state, rng, deadline, cfg) do
    cond do
      state.crashes != [] ->
        {state, rng}

      cfg.max_runs > 0 and state.execs >= cfg.max_runs ->
        {state, rng}

      System.monotonic_time(:millisecond) >= deadline ->
        {state, rng}

      true ->
        corpus_tuple = List.to_tuple(state.corpus)
        {idx, rng} = :rand.uniform_s(tuple_size(corpus_tuple), rng)
        base = elem(corpus_tuple, idx - 1)
        {cand, rng} = P2PFuzz.mutate(base, rng, corpus: corpus_tuple, target: state.target)
        state = eval_input(state, cand, false, cfg)
        loop(state, rng, deadline, cfg)
    end
  end

  defp eval_input(state, input, seed?, cfg) do
    for m <- state.mods, do: :code.reset_coverage(m)

    case P2PFuzz.check(state.target, input) do
      :ok ->
        {new_line?, new_bucket?, lines_hit, cov_buckets} =
          collect_coverage(state.mods, state.lines_hit, state.cov_buckets)

        state = %{state | execs: state.execs + 1, lines_hit: lines_hit, cov_buckets: cov_buckets}

        if new_line? or new_bucket? or seed? do
          add_to_corpus(state, input, new_line?, seed?, cfg.max_corpus)
        else
          state
        end

      {:fail, reason} ->
        minimized = P2PFuzz.minimize(state.target, input)
        path = write_crash(cfg.crashes_dir, state.target, minimized)

        IO.puts(
          :stderr,
          "\n[CRASH] target=#{state.target} reason=#{inspect(reason, limit: 10)}\n" <>
            "        input=#{byte_size(input)}B -> minimized=#{byte_size(minimized)}B\n" <>
            "        saved=#{path}\n" <>
            "        hex=#{Base.encode16(binary_part(minimized, 0, min(byte_size(minimized), 128)), case: :lower)}"
        )

        %{state | execs: state.execs + 1, crashes: [{path, reason} | state.crashes]}
    end
  end

  defp collect_coverage(mods, lines_hit, cov_buckets) do
    Enum.reduce(mods, {false, false, lines_hit, cov_buckets}, fn mod, {nl, nb, lh, cb} ->
      Enum.reduce(:code.get_coverage(:line, mod), {nl, nb, lh, cb}, fn
        {_line, 0}, acc ->
          acc

        {line, count}, {nl2, nb2, lh2, cb2} ->
          key = {mod, line}
          bucket = hit_bucket(count)
          prev = Map.get(cb2, key, 0)

          cond do
            prev == 0 ->
              {true, true, MapSet.put(lh2, key), Map.put(cb2, key, bucket)}

            bucket > prev ->
              {nl2, true, lh2, Map.put(cb2, key, bucket)}

            true ->
              {nl2, nb2, lh2, cb2}
          end
      end)
    end)
  end

  # AFL/libFuzzer-style log2 hit-count buckets.
  defp hit_bucket(1), do: 1
  defp hit_bucket(2), do: 2
  defp hit_bucket(c) when c <= 4, do: 3
  defp hit_bucket(c) when c <= 8, do: 4
  defp hit_bucket(c) when c <= 16, do: 5
  defp hit_bucket(c) when c <= 64, do: 6
  defp hit_bucket(_), do: 7

  defp add_to_corpus(state, input, new_line?, seed?, max_corpus) do
    h = :crypto.hash(:sha256, input)

    if MapSet.member?(state.corpus_hashes, h) do
      state
    else
      corpus =
        if length(state.corpus) >= max_corpus do
          # Prefer keeping compact inputs when evicting.
          [input | Enum.take(Enum.sort_by(state.corpus, &byte_size/1), max_corpus - 1)]
        else
          [input | state.corpus]
        end

      saved_new =
        if new_line? and not seed? and byte_size(input) <= 16_384,
          do: [input | state.saved_new],
          else: state.saved_new

      %{
        state
        | corpus: corpus,
          corpus_hashes: MapSet.put(state.corpus_hashes, h),
          saved_new: saved_new
      }
    end
  end

  defp count_total_lines(mods) do
    Enum.sum(for m <- mods, do: length(:code.get_coverage(:line, m)))
  end

  defp load_disk_corpus(dir) do
    if File.dir?(dir) do
      dir
      |> File.ls!()
      |> Enum.sort()
      |> Enum.filter(&String.ends_with?(&1, ".bin"))
      |> Enum.map(&File.read!(Path.join(dir, &1)))
    else
      []
    end
  end

  defp save_corpus_entries(dir, entries) do
    File.mkdir_p!(dir)

    for bin <- entries do
      name =
        (:crypto.hash(:sha256, bin) |> Base.encode16(case: :lower) |> binary_part(0, 16)) <>
          ".bin"

      path = Path.join(dir, name)
      unless File.exists?(path), do: File.write!(path, bin)
    end
  end

  defp write_crash(dir, target, bin) do
    target_dir = Path.join(dir, Atom.to_string(target))
    File.mkdir_p!(target_dir)
    hash = :crypto.hash(:sha256, bin) |> Base.encode16(case: :lower) |> binary_part(0, 16)
    path = Path.join(target_dir, "crash-#{hash}.bin")
    File.write!(path, bin)
    path
  end
end

Exnode.FuzzRunner.main(System.argv())
