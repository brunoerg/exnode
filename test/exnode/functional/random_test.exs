defmodule Exnode.Functional.RandomTest do
  @moduledoc """
  Random programs of blocks, forks, txs, connections and restarts, against a
  model of the chain (`Exnode.Lab.Random`). `LAB_RUNS=500` runs more of them.
  """
  use Exnode.Lab
  use ExUnitProperties

  alias Exnode.Lab.Random

  @moduletag timeout: :infinity

  defp runs(default), do: String.to_integer(System.get_env("LAB_RUNS") || "#{default}")

  property "exnode nodes agree with the model", ctx do
    check all(program <- Random.program(), max_runs: runs(25), max_shrinking_steps: 60) do
      Random.run(ctx, [:exnode, :exnode, :exnode], program)
    end
  end

  # Programs that failed once.
  @programs [
    # RPC still showed c the tip from before the blocks its mempool knew of.
    [
      {:connect, 2, 1},
      {:tx, 2, 24, 5},
      {:connect, 0, 2},
      {:mine, 1, 2, 255},
      {:mine, 0, 3, 255},
      {:mine, 1, 3, 255}
    ],
    # The same, for a tx that only blocks b did not show yet made valid.
    [
      {:mine, 2, 1, 255},
      {:connect, 2, 1},
      {:fork, 0, 4, 3, 255},
      {:connect, 1, 0},
      {:fork, 0, 2, 2, 169},
      {:tx, 1, 13, 3}
    ]
  ]

  for {program, i} <- Enum.with_index(@programs, 1) do
    @program program
    test "exnode nodes agree with the model: program #{i}", ctx do
      Random.run(ctx, [:exnode, :exnode, :exnode], @program)
    end
  end

  @tag :interop
  property "exnode and Core agree with the model and with each other", ctx do
    check all(program <- Random.program(), max_runs: runs(6), max_shrinking_steps: 20) do
      Random.run(ctx, [:exnode_os, :core, :exnode], program)
    end
  end

  @interop_programs [
    # Restarted OS node rolls back a block, then gets an equal-work fork before
    # fetching the base tip that its miner just announced.
    [{:restart, 0}, {:fork, 0, 3, 1, 0}]
  ]

  for {program, i} <- Enum.with_index(@interop_programs, 1) do
    @program program
    @tag :interop
    test "exnode and Core agree with the model: program #{i}", ctx do
      Random.run(ctx, [:exnode_os, :core, :exnode], @program)
    end
  end

  @tag :interop
  property "Core nodes agree with the model: it is right", ctx do
    check all(program <- Random.program(), max_runs: runs(4), max_shrinking_steps: 20) do
      Random.run(ctx, [:core, :core, :core], program)
    end
  end
end
