defmodule Exnode.BulkIBD.Native do
  @moduledoc """
  Native C11 NIF for two-phase parallel bulk milestone IBD:
  buffered partitioned spool writing, parallel per-bucket txindex/input
  sorting and join, global spend range sorting with double-spend detection,
  and per-block undo reassembly.
  """

  @on_load :load_nif

  @doc false
  def load_nif do
    path = :filename.join(:code.priv_dir(:exnode), ~c"native/bulk_ibd_nif")
    :erlang.load_nif(path, 0)
  end

  def spool_open(dir, num_buckets), do: spool_open_nif(dir, num_buckets)

  def spool_append_block(writer, block_id, base_out, base_in, compact_txs),
    do: spool_append_block_nif(writer, block_id, base_out, base_in, compact_txs)

  def spool_close(writer), do: spool_close_nif(writer)

  def join_bucket(
        bucket_id,
        tx_path,
        in_path,
        out_txindex_path,
        spends_dir,
        undo_dir,
        total_outputs,
        num_spend_ranges,
        total_blocks,
        num_undo_buckets
      ) do
    join_bucket_nif(
      bucket_id,
      tx_path,
      in_path,
      out_txindex_path,
      spends_dir,
      undo_dir,
      total_outputs,
      num_spend_ranges,
      total_blocks,
      num_undo_buckets
    )
  end

  def sort_spends_range(in_paths, out_sorted_path),
    do: sort_spends_range_nif(in_paths, out_sorted_path)

  def sort_undo_bucket(in_paths, out_undo_path),
    do: sort_undo_bucket_nif(in_paths, out_undo_path)

  defp spool_open_nif(_dir, _num_buckets), do: :erlang.nif_error(:nif_not_loaded)

  defp spool_append_block_nif(_w, _bid, _bout, _bin, _compact),
    do: :erlang.nif_error(:nif_not_loaded)

  defp spool_close_nif(_w), do: :erlang.nif_error(:nif_not_loaded)

  defp join_bucket_nif(_b, _tp, _ip, _otp, _sd, _ud, _to, _nsr, _tb, _nub),
    do: :erlang.nif_error(:nif_not_loaded)

  defp sort_spends_range_nif(_in_paths, _out_path), do: :erlang.nif_error(:nif_not_loaded)
  defp sort_undo_bucket_nif(_in_paths, _out_path), do: :erlang.nif_error(:nif_not_loaded)
end
