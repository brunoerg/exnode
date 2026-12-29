defmodule Exnode.Test.Fifo do
  @moduledoc """
  Test helper: a named pipe in place of a file. Opening it for reading blocks in
  native code until `release/1`, so a process can be killed inside a native call.
  """

  @doc "Puts a pipe at `path`, replacing the file there if any."
  def make!(path) do
    File.rm(path)
    {_, 0} = System.cmd("mkfifo", [path])
    :ok
  end

  @doc "Lets the blocked readers go on: they read end of file. Needs one to be waiting."
  def release(path) do
    Task.async(fn ->
      {:ok, fd} = :file.open(path, [:write, :raw])
      :ok = :file.close(fd)
    end)
    |> Task.await(10_000)
  end
end
