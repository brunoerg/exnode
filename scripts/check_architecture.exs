#!/usr/bin/env elixir
# Architectural ratchet script for exnode.
# Enforces single-owner writes, strict cross-layer boundaries, dynamic atom
# hygiene, Process.sleep bounds, and pure-core clock determinism via Elixir AST.
#
# Run: elixir scripts/check_architecture.exs

defmodule Exnode.ArchCheck do
  @rocksdb_owner "lib/exnode/store/kv.ex"
  # `flush.lock` (clean-close marker) and `store.lock` (OS lock).
  @lock_files ["flush.lock", "store.lock"]
  @lock_files_owner "lib/exnode/store/guard.ex"

  @ets_write_owners MapSet.new([
                      "lib/exnode/archive.ex",
                      "lib/exnode/chain/header_index.ex",
                      "lib/exnode/chain/state.ex",
                      "lib/exnode/chain/view.ex",
                      "lib/exnode/node/runtime.ex",
                      "lib/exnode/p2p/ban_man.ex",
                      "lib/exnode/store/guard.ex"
                    ])

  @pure_core_prefixes [
    "lib/exnode/codec/",
    "lib/exnode/consensus/",
    "lib/exnode/crypto/",
    "lib/exnode/validation/"
  ]

  @forbidden_in_core MapSet.new([:P2P, :Mempool, :RPC, :REST, :Index, :CLI, :Node])

  @api_prefixes [
    "lib/exnode/rpc/",
    "lib/exnode/rest/"
  ]

  # Deterministic pure modules that must never read wall-clock or monotonic time.
  @clock_free_files MapSet.new([
                      "lib/exnode/chain/outcome.ex",
                      "lib/exnode/mempool/accept.ex",
                      "lib/exnode/mempool/linearize.ex",
                      "lib/exnode/mempool/package.ex",
                      "lib/exnode/mempool/policy.ex",
                      "lib/exnode/mempool/pool.ex",
                      "lib/exnode/p2p/ban_list.ex",
                      "lib/exnode/p2p/compact_block.ex",
                      "lib/exnode/p2p/eviction.ex",
                      "lib/exnode/p2p/frame.ex",
                      "lib/exnode/p2p/frame_buffer.ex",
                      "lib/exnode/p2p/outbound_rotation.ex",
                      "lib/exnode/p2p/sub_net.ex",
                      "lib/exnode/p2p/tx_relay/orphanage.ex",
                      "lib/exnode/p2p/tx_relay/request_tracker.ex",
                      "lib/exnode/p2p/v2/cipher.ex"
                    ])

  @clock_free_prefixes [
    "lib/exnode/codec/",
    "lib/exnode/consensus/",
    "lib/exnode/crypto/"
  ]

  # Baselines that may only stay flat or decrease.
  @to_atom_allowlist %{
    "lib/exnode/archive.ex" => 1,
    "lib/exnode/p2p/message.ex" => 5,
    "lib/exnode/shadow.ex" => 1
  }

  @sleep_allowlist %{
    "lib/exnode/cli.ex" => 1,
    "lib/exnode/p2p/listener.ex" => 1,
    "lib/exnode/shadow.ex" => 1,
    "lib/exnode/store/kv.ex" => 1
  }

  def run do
    files =
      Path.wildcard("lib/exnode/**/*.ex")
      |> Enum.sort()

    if files == [] do
      IO.puts(:stderr, "ERROR: no files matched lib/exnode/**/*.ex (run from repo root)")
      System.halt(1)
    end

    acc = %{
      errors: [],
      to_atom: %{},
      sleeps: %{},
      files_checked: length(files)
    }

    acc = Enum.reduce(files, acc, &check_file/2)
    acc = check_ratchet(acc, :to_atom, @to_atom_allowlist, "dynamic atom creation")
    acc = check_ratchet(acc, :sleeps, @sleep_allowlist, "Process.sleep / :timer.sleep")

    if acc.errors == [] do
      IO.puts(
        "architecture check OK (#{acc.files_checked} files; " <>
          "0 single-owner violations, 0 layer violations, 0 clock-hygiene violations, " <>
          "dynamic_atoms=#{sum_counts(acc.to_atom)}/#{sum_counts(@to_atom_allowlist)}, " <>
          "sleeps=#{sum_counts(acc.sleeps)}/#{sum_counts(@sleep_allowlist)})"
      )
    else
      IO.puts(:stderr, "architecture check FAILED (#{length(acc.errors)} violation(s)):")
      for err <- Enum.reverse(acc.errors), do: IO.puts(:stderr, "  - #{err}")
      System.halt(1)
    end
  end

  defp check_file(path, acc) do
    ast = Code.string_to_quoted!(File.read!(path), file: path)
    in_core? =
      path != "lib/exnode/validation/script_exec.ex" and
        Enum.any?(@pure_core_prefixes, &String.starts_with?(path, &1))
    in_api? = Enum.any?(@api_prefixes, &String.starts_with?(path, &1))

    clock_free? =
      MapSet.member?(@clock_free_files, path) or
        Enum.any?(@clock_free_prefixes, &String.starts_with?(path, &1))

    {_ast, acc} =
      Macro.prewalk(ast, acc, fn
        # Skip docstrings/moduledocs/typedocs so prose mentions are not flagged.
        {:@, _, [{attr, _, _}]}, acc when attr in [:doc, :moduledoc, :typedoc] ->
          {nil, acc}

        # Check 1: Single-owner :rocksdb (direct calls or apply(:rocksdb, ...))
        {{:., meta, [:rocksdb, fun]}, _, _}, acc ->
          acc =
            if path != @rocksdb_owner do
              add_error(acc, path, meta, "direct :rocksdb.#{fun} call outside #{@rocksdb_owner}")
            else
              acc
            end

          {nil, acc}

        :rocksdb = node, acc ->
          acc =
            if path != @rocksdb_owner do
              add_error(acc, path, [], "reference to :rocksdb outside #{@rocksdb_owner}")
            else
              acc
            end

          {node, acc}

        # Check 2: Single-owner lock file names in code
        node, acc when node in @lock_files ->
          acc =
            if path != @lock_files_owner do
              add_error(acc, path, [], "literal #{inspect(node)} outside #{@lock_files_owner}")
            else
              acc
            end

          {node, acc}

        # Check 3: Single-owner ETS writes
        {{:., meta, [:ets, fun]}, _, _} = node, acc
        when fun in [
               :insert,
               :insert_new,
               :delete,
               :delete_object,
               :delete_all_objects,
               :update_element,
               :update_counter,
               :take,
               :match_delete,
               :select_delete,
               :select_replace
             ] ->
          acc =
            if not MapSet.member?(@ets_write_owners, path) do
              add_error(acc, path, meta, "direct :ets.#{fun} mutation outside authoritative owner")
            else
              acc
            end

          {node, acc}

        # Check 4: Cross-layer boundaries (explicit Exnode.* aliases and multi-aliases)
        {:alias, meta, [{{:., _, [{:__aliases__, _, [:Exnode | prefix]}, :{}]}, _, entries}]},
        acc ->
          acc =
            Enum.reduce(entries, acc, fn
              {:__aliases__, _, subparts}, a ->
                check_alias_parts(a, path, meta, [:Exnode | prefix] ++ subparts, in_core?, in_api?)

              _, a ->
                a
            end)

          {nil, acc}

        {:__aliases__, meta, [:Exnode | _] = parts} = node, acc ->
          {node, check_alias_parts(acc, path, meta, parts, in_core?, in_api?)}

        # Check 5: Dynamic atom creation ratchet
        {{:., _, [{:__aliases__, _, [:String]}, :to_atom]}, _, _} = node, acc ->
          {node, bump(acc, :to_atom, path)}

        {{:., _, [:erlang, fun]}, _, _} = node, acc
        when fun in [:binary_to_atom, :list_to_atom] ->
          {node, bump(acc, :to_atom, path)}

        # Check 6: Process.sleep / :timer.sleep ratchet
        {{:., _, [{:__aliases__, _, [:Process]}, :sleep]}, _, _} = node, acc ->
          {node, bump(acc, :sleeps, path)}

        {{:., _, [:timer, :sleep]}, _, _} = node, acc ->
          {node, bump(acc, :sleeps, path)}

        # Check 7: Pure-core clock hygiene
        {{:., meta, [{:__aliases__, _, [:System]}, fun]}, _, _} = node, acc
        when clock_free? and fun in [:os_time, :monotonic_time, :system_time] ->
          {node, add_error(acc, path, meta, "wall/monotonic clock System.#{fun} in pure core")}

        {{:., meta, [:erlang, fun]}, _, _} = node, acc
        when clock_free? and fun in [:monotonic_time, :system_time, :timestamp] ->
          {node, add_error(acc, path, meta, "clock :erlang.#{fun} in pure core")}

        {{:., meta, [:os, :system_time]}, _, _} = node, acc when clock_free? ->
          {node, add_error(acc, path, meta, "clock :os.system_time in pure core")}

        node, acc ->
          {node, acc}
      end)

    acc
  end

  defp check_alias_parts(acc, path, meta, [:Exnode, top | rest], in_core?, in_api?) do
    acc =
      if in_core? and MapSet.member?(@forbidden_in_core, top) do
        add_error(
          acc,
          path,
          meta,
          "layer violation: pure core references Exnode.#{Enum.join([top | rest], ".")}"
        )
      else
        acc
      end

    if in_api? and top == :Store and match?([:KV | _], rest) and rest != [:KV, :Error] do
      add_error(
        acc,
        path,
        meta,
        "layer violation: RPC/REST references Exnode.Store.KV directly (must use committed reader APIs)"
      )
    else
      acc
    end
  end

  defp check_alias_parts(acc, _path, _meta, _parts, _in_core?, _in_api?), do: acc

  defp check_ratchet(acc, bucket, allowlist, label) do
    counts = Map.fetch!(acc, bucket)

    Enum.reduce(counts, acc, fn {path, n}, a ->
      max_n = Map.get(allowlist, path, 0)

      if n > max_n do
        add_error(
          a,
          path,
          [],
          "#{label} ratchet exceeded: found #{n}, allowed <= #{max_n}"
        )
      else
        a
      end
    end)
  end

  defp bump(acc, bucket, path) do
    update_in(acc, [bucket, path], &((&1 || 0) + 1))
  end

  defp add_error(acc, path, meta, msg) do
    loc =
      case Keyword.get(meta, :line) do
        nil -> path
        line -> "#{path}:#{line}"
      end

    %{acc | errors: ["#{loc}: #{msg}" | acc.errors]}
  end

  defp sum_counts(map), do: map |> Map.values() |> Enum.sum()
end

Exnode.ArchCheck.run()
