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

  @tag :interop
  property "exnode and Core agree with the model and with each other", ctx do
    check all(program <- Random.program(), max_runs: runs(6), max_shrinking_steps: 20) do
      Random.run(ctx, [:exnode_os, :core, :exnode], program)
    end
  end

  @tag :interop
  property "Core nodes agree with the model: it is right", ctx do
    check all(program <- Random.program(), max_runs: runs(4), max_shrinking_steps: 20) do
      Random.run(ctx, [:core, :core, :core], program)
    end
  end
end
