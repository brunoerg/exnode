defmodule Exnode.Archive.SpentBitset do
  @moduledoc """
  Lock-free concurrent native bitset tracking committed spent output IDs
  (1 bit per monotonic `output_id`, ~405 MiB for all 3.4B mainnet outputs).

  Maintained incrementally on fresh archives from genesis (`set_many/2` inside
  `Archive.flush/3`'s visibility swap, `clear_many/2` on `Archive.disconnect_tip/1`)
  and shared read-only with `Archive.reader/1` so `Archive.spent_many/2`
  answers committed spend checks in memory without hitting RocksDB's `:spends`
  column family or its multi-GB bloom filters.
  """

  @on_load :load_nif

  @doc false
  def load_nif do
    path = :filename.join(:code.priv_dir(:exnode), ~c"native/bitset_nif")
    :erlang.load_nif(path, 0)
  end

  @doc "Creates an empty bitset (0 chunk bytes allocated until first set)."
  def new, do: new_nif()

  @doc "Sets bits for all `ids`. Returns `:ok` or `:out_of_range` if any ID exceeds capacity."
  def set_many(bs, []), do: if(is_reference(bs), do: :ok, else: raise(ArgumentError))
  def set_many(bs, ids), do: set_many_nif(bs, ids)

  @doc "Clears bits for all `ids` (block disconnect)."
  def clear_many(bs, []), do: if(is_reference(bs), do: :ok, else: raise(ArgumentError))
  def clear_many(bs, ids), do: clear_many_nif(bs, ids)

  @doc "Lock-free filter returning `{:ok, spent_ids}` (subset of `ids` whose bit is 1) or `:fallback`."
  def filter_spent(bs, []), do: if(is_reference(bs), do: {:ok, []}, else: raise(ArgumentError))
  def filter_spent(bs, ids), do: filter_spent_nif(bs, ids)

  @doc "Native bytes allocated by this bitset's directory and chunks."
  def bytes(bs), do: bytes_nif(bs)

  defp new_nif, do: :erlang.nif_error(:nif_not_loaded)
  defp set_many_nif(_bs, _ids), do: :erlang.nif_error(:nif_not_loaded)
  defp clear_many_nif(_bs, _ids), do: :erlang.nif_error(:nif_not_loaded)
  defp filter_spent_nif(_bs, _ids), do: :erlang.nif_error(:nif_not_loaded)
  defp bytes_nif(_bs), do: :erlang.nif_error(:nif_not_loaded)
end
