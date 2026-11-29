#!/usr/bin/env elixir
# Formal model synchronization check for exnode.
#
# Verifies:
# 1. Every formal/tla/*.tla spec declares a `Models:` block citing existing
#    production files and existing function/callback names in those files.
# 2. Every formal/tla/*.tla spec has both a `*_Fixed.cfg` and at least one
#    intentionally failing `*_Buggy*.cfg` regression config.
# 3. formal/lean/ExnodeFormal/Generated.lean matches production Elixir tables
#    (`mix exnode.export_formal_tables --check`).
#
# Run: elixir scripts/check_model_sync.exs

defmodule Exnode.ModelSyncCheck do
  def run do
    tla_files = Path.wildcard("formal/tla/*.tla") |> Enum.sort()

    if tla_files == [] do
      IO.puts(:stderr, "ERROR: no TLA+ specs found in formal/tla/*.tla")
      System.halt(1)
    end

    errors =
      Enum.flat_map(tla_files, &check_tla_spec/1) ++
        check_lean_files()

    if errors == [] do
      IO.puts("model sync check OK (#{length(tla_files)} TLA+ specs + Lean 4 tables verified)")
    else
      IO.puts(:stderr, "model sync check FAILED (#{length(errors)} issue(s)):")
      for e <- errors, do: IO.puts(:stderr, "  - #{e}")
      System.halt(1)
    end
  end

  defp check_tla_spec(tla_path) do
    base = Path.rootname(tla_path)
    src = File.read!(tla_path)

    fixed_cfg = base <> "_Fixed.cfg"
    buggy_cfgs = Path.wildcard(base <> "_Buggy*.cfg")

    cfg_errors =
      []
      |> maybe_add(not File.exists?(fixed_cfg), "#{tla_path}: missing #{fixed_cfg}")
      |> maybe_add(buggy_cfgs == [], "#{tla_path}: missing at least one #{base}_Buggy*.cfg")

    model_lines =
      Regex.scan(~r/^\s*\*\s+(lib\/[^\s]+\.ex)\s*\(([^)]+)\)/m, src)

    model_errors =
      if model_lines == [] do
        ["#{tla_path}: missing `Models:` entries matching `* lib/...ex (fn1/1, ...)`"]
      else
        Enum.flat_map(model_lines, fn [_, prod_path, fns_str] ->
          if not File.exists?(prod_path) do
            ["#{tla_path}: modeled file does not exist: #{prod_path}"]
          else
            prod_src = File.read!(prod_path)

            fns_str
            |> String.split(",")
            |> Enum.map(&String.trim/1)
            |> Enum.reject(&(&1 == ""))
            |> Enum.flat_map(fn item ->
              # Extract function identifier (before `/` or `(`)
              fn_name =
                item
                |> String.split(["/", "("])
                |> hd()
                |> String.trim()

              pattern = Regex.compile!("\\bdefp?\\s+#{Regex.escape(fn_name)}(?:\\s|\\(|$)")

              if Regex.match?(pattern, prod_src) do
                []
              else
                ["#{tla_path}: modeled function `#{item}` not found in #{prod_path}"]
              end
            end)
          end
        end)
      end

    cfg_errors ++ model_errors
  end

  defp check_lean_files do
    required = [
      "formal/lean/lean-toolchain",
      "formal/lean/lakefile.toml",
      "formal/lean/ExnodeFormal.lean",
      "formal/lean/ExnodeFormal/Generated.lean",
      "formal/lean/ExnodeFormal/Proofs.lean"
    ]

    missing =
      for f <- required, not File.exists?(f), do: "missing Lean formal file: #{f}"

    if missing != [] do
      missing
    else
      case System.cmd("mix", ["exnode.export_formal_tables", "--check"], stderr_to_stdout: true) do
        {_out, 0} ->
          []

        {out, code} ->
          ["mix exnode.export_formal_tables --check exited #{code}: #{String.trim(out)}"]
      end
    end
  end

  defp maybe_add(list, true, msg), do: [msg | list]
  defp maybe_add(list, false, _msg), do: list
end

Exnode.ModelSyncCheck.run()
