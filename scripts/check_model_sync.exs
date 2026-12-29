#!/usr/bin/env elixir
# Formal model synchronization check for exnode.
#
# Verifies:
# 1. Every formal/tla/*.tla spec has a `Models:` block in its header comment, in
#    which every line cites an existing production file and the `name/arity` of
#    functions that this file defines.
# 2. Every formal/tla/*.tla spec has
#    - a `*_Fixed.cfg` that checks every operator declared below the spec's
#      `(* Invariants *)` and `(* Properties *)` markers, and
#    - at least one `*_Buggy*.cfg`, each naming the check it must violate, other
#      than TypeOK, in a `\* EXPECT_VIOLATION: <Name>` line (scripts/run_tla.sh
#      verifies that TLC reports this violation).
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

  @model_line ~r/^\s*\*\s+(lib\/[^\s]+\.ex)\s*\(([^)]+)\)\s*$/
  @model_item ~r/^([a-z_][A-Za-z0-9_]*[?!]?)\/(\d+)$/
  @section_marker ~r/^\(\*\s*(?:Invariants|Properties)\s*\*\)\s*$/m
  @expect_line ~r/^\s*\\\*\s*EXPECT_VIOLATION:(.*)$/m
  @allow_deadlock_line ~r/^\s*\\\*\s*ALLOW_DEADLOCK\s*$/m

  @cfg_sections %{
    "INVARIANT" => :checks,
    "INVARIANTS" => :checks,
    "PROPERTY" => :checks,
    "PROPERTIES" => :checks,
    "SPECIFICATION" => :other,
    "INIT" => :other,
    "NEXT" => :other,
    "CONSTANT" => :other,
    "CONSTANTS" => :other,
    "CONSTRAINT" => :other,
    "CONSTRAINTS" => :other,
    "ACTION_CONSTRAINT" => :other,
    "ACTION_CONSTRAINTS" => :other,
    "SYMMETRY" => :other,
    "VIEW" => :other,
    "ALIAS" => :other,
    "POSTCONDITION" => :other,
    "CHECK_DEADLOCK" => :check_deadlock
  }

  defp check_tla_spec(tla_path) do
    base = Path.rootname(tla_path)
    src = File.read!(tla_path)
    declared = declared_checks(src)

    marker_errors =
      if declared == [],
        do: ["#{tla_path}: no operators below `(* Invariants *)` / `(* Properties *)` markers"],
        else: []

    buggy_errors =
      case Path.wildcard(base <> "_Buggy*.cfg") do
        [] -> ["#{tla_path}: missing at least one #{base}_Buggy*.cfg"]
        cfgs -> Enum.flat_map(cfgs, &check_buggy_cfg/1)
      end

    marker_errors ++
      check_fixed_cfg(tla_path, base <> "_Fixed.cfg", declared) ++
      buggy_errors ++ check_models(tla_path, src)
  end

  # --- configs -----------------------------------------------------------------

  defp check_fixed_cfg(tla_path, cfg_path, declared) do
    if File.exists?(cfg_path) do
      cfg_src = File.read!(cfg_path)
      cfg = parse_cfg(cfg_src)

      missing =
        for name <- declared, name not in cfg.checks do
          "#{cfg_path}: does not check `#{name}`, which #{tla_path} declares"
        end

      missing
      |> maybe_add(
        cfg.checks -- ["TypeOK"] == [],
        "#{cfg_path}: checks no invariant or property besides TypeOK"
      )
      |> maybe_add(cfg.check_deadlock != [], "#{cfg_path}: must not set CHECK_DEADLOCK")
      |> maybe_add(
        cfg_src =~ @allow_deadlock_line,
        "#{cfg_path}: ALLOW_DEADLOCK is only for *_Buggy*.cfg"
      )
    else
      ["#{tla_path}: missing #{cfg_path}"]
    end
  end

  defp check_buggy_cfg(cfg_path) do
    cfg_src = File.read!(cfg_path)
    cfg = parse_cfg(cfg_src)

    expect_errors =
      case Regex.scan(@expect_line, cfg_src, capture: :all_but_first) do
        [[value]] ->
          name = String.trim(value)

          cond do
            not (name =~ ~r/^\w+$/) ->
              ["#{cfg_path}: malformed EXPECT_VIOLATION name `#{name}`"]

            name == "TypeOK" ->
              ["#{cfg_path}: EXPECT_VIOLATION must not be TypeOK"]

            name not in cfg.checks ->
              ["#{cfg_path}: EXPECT_VIOLATION `#{name}` is not in its INVARIANTS or PROPERTIES"]

            true ->
              []
          end

        [] ->
          ["#{cfg_path}: missing `\\* EXPECT_VIOLATION: <Name>`"]

        _ ->
          ["#{cfg_path}: more than one EXPECT_VIOLATION"]
      end

    maybe_add(
      expect_errors,
      cfg.check_deadlock != [],
      "#{cfg_path}: must not set CHECK_DEADLOCK (use `\\* ALLOW_DEADLOCK`)"
    )
  end

  # Names of the 0-arity operators defined below the first section marker.
  defp declared_checks(src) do
    case Regex.split(@section_marker, src, parts: 2) do
      [_, checks] ->
        ~r/^(\w+)\s*==/m
        |> Regex.scan(strip_comments(checks), capture: :all_but_first)
        |> List.flatten()

      [_] ->
        []
    end
  end

  # The words of a TLC config by kind of section, e.g. all names of INVARIANTS and
  # PROPERTIES sections under `:checks`.
  defp parse_cfg(src) do
    {_section, words} =
      src
      |> strip_comments()
      |> String.split()
      |> Enum.reduce({:other, %{checks: [], check_deadlock: [], other: []}}, fn word,
                                                                                {section, acc} ->
        case @cfg_sections do
          %{^word => new_section} -> {new_section, acc}
          _ -> {section, Map.update!(acc, section, &[word | &1])}
        end
      end)

    words
  end

  defp strip_comments(src) do
    src
    |> String.replace(~r/\(\*.*?\*\)/s, "")
    |> String.replace(~r/\\\*.*$/m, "")
  end

  # --- Models: header ------------------------------------------------------------

  defp check_models(tla_path, src) do
    header =
      case Regex.run(~r/\(\*.*?\*\)/s, src) do
        [comment] -> String.split(comment, "\n")
        nil -> []
      end

    case Enum.split_while(header, &(not (&1 =~ ~r/^\s*\*\s+Models:\s*$/))) do
      {_, []} ->
        ["#{tla_path}: missing `Models:` line in the header comment"]

      {before, [_ | rest]} ->
        {block, tail} =
          Enum.split_while(rest, &(not (&1 =~ ~r/^\s*\*\s*$/ or &1 =~ ~r/\*\)\s*$/)))

        stray =
          for line <- before ++ tail, line =~ @model_line do
            "#{tla_path}: `Models:` entry outside of the block: #{String.trim(line)}"
          end

        empty = if block == [], do: ["#{tla_path}: empty `Models:` block"], else: []
        empty ++ stray ++ Enum.flat_map(block, &check_model_line(tla_path, &1))
    end
  end

  defp check_model_line(tla_path, line) do
    case Regex.run(@model_line, line, capture: :all_but_first) do
      nil ->
        [
          "#{tla_path}: malformed `Models:` line `#{String.trim(line)}`, " <>
            "expected `* lib/...ex (fn1/1, ...)`"
        ]

      [prod_path, items] ->
        if File.regular?(prod_path) do
          defined = defined_functions(prod_path)

          items
          |> String.split(",")
          |> Enum.map(&String.trim/1)
          |> Enum.flat_map(&check_model_item(tla_path, prod_path, defined, &1))
        else
          ["#{tla_path}: modeled file does not exist: #{prod_path}"]
        end
    end
  end

  defp check_model_item(tla_path, prod_path, defined, item) do
    with [name, arity] <- Regex.run(@model_item, item, capture: :all_but_first),
         true <- MapSet.member?(defined, {name, String.to_integer(arity)}) do
      []
    else
      nil ->
        ["#{tla_path}: modeled function `#{item}` is not of the form name/arity"]

      false ->
        ["#{tla_path}: modeled function `#{item}` not found in #{prod_path}"]
    end
  end

  # `{name, arity}` of every def/defp in the file. Default arguments define
  # several arities: `def f(a, b \\ nil)` is f/1 and f/2.
  defp defined_functions(path) do
    ast = Code.string_to_quoted!(File.read!(path), file: path)

    {_ast, functions} =
      Macro.prewalk(ast, MapSet.new(), fn
        {kind, _, [head | _]} = node, acc when kind in [:def, :defp] ->
          {node, Enum.into(head_arities(head), acc)}

        node, acc ->
          {node, acc}
      end)

    functions
  end

  defp head_arities({:when, _, [head | _]}), do: head_arities(head)

  defp head_arities({name, _, args}) when is_atom(name) do
    args = if is_list(args), do: args, else: []
    defaults = Enum.count(args, &match?({:\\, _, _}, &1))
    for arity <- (length(args) - defaults)..length(args), do: {Atom.to_string(name), arity}
  end

  defp head_arities(_unquoted), do: []

  # --- Lean ----------------------------------------------------------------------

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
