defmodule Exnode.Archive.Fadvise do
  @moduledoc """
  Advisory OS page-cache eviction (`POSIX_FADV_DONTNEED` on Linux, no-op
  elsewhere) for cold write-only archive segments (`:inputs`, `:witness`).
  """

  @on_load :load_nif

  @doc false
  def load_nif do
    path = :filename.join(:code.priv_dir(:exnode), ~c"native/fadvise_nif")
    :erlang.load_nif(path, 0)
  end

  @doc "Best-effort hint to drop clean cached pages of `path` from the OS page cache."
  @spec dontneed(Path.t()) :: :ok
  def dontneed(path) when is_binary(path), do: dontneed_nif(path)

  defp dontneed_nif(_path), do: :erlang.nif_error(:nif_not_loaded)
end
