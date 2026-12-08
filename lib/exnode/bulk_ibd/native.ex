defmodule Exnode.BulkIBD.Native do
  @moduledoc """
  Native C11/C++17 NIF backing `Exnode.BulkIBD` (Track 2 / Path B):

  * Buffered partitioned spool writer (`spool_open/2`, `spool_append_block/5`,
    `spool_close/1`)
  * Per-bucket parallel sort + direct C++ `rocksdb::SstFileWriter` `:txindex`
    emission + prefix-indexed input join (`join_bucket/11`)
  * Global spend O(N) LSD radix sort + double-spend detection + direct C++
    `rocksdb::SstFileWriter` `:spends` emission (`sort_spends_range/3`)
  * Per-block-range O(N) LSD radix undo sort (`sort_undo_bucket/2`)
  """

  @on_load :load_nif

  def load_nif do
    path =
      :code.priv_dir(:exnode)
      |> to_string()
      |> Path.join("native/bulk_ibd_nif")
      |> String.to_charlist()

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
        out_sst_path,
        spends_dir,
        undo_dir,
        total_outputs,
        num_spend_ranges,
        total_blocks,
        num_undo_buckets,
        use_lz4 \\ 1
      ) do
    join_bucket_nif(
      bucket_id,
      tx_path,
      in_path,
      out_sst_path,
      spends_dir,
      undo_dir,
      total_outputs,
      num_spend_ranges,
      total_blocks,
      num_undo_buckets,
      use_lz4
    )
  end

  def sort_spends_range(in_paths, out_sst_path, use_lz4 \\ 1),
    do: sort_spends_range_nif(in_paths, out_sst_path, use_lz4)

  def sort_undo_bucket(in_paths, out_undo_path),
    do: sort_undo_bucket_nif(in_paths, out_undo_path)

  def sst_writer_open(path, with_bloom, use_lz4),
    do: sst_writer_open_nif(path, with_bloom, use_lz4)

  def sst_writer_put_batch(writer, packed_kv_bin),
    do: sst_writer_put_batch_nif(writer, packed_kv_bin)

  def sst_writer_finish(writer),
    do: sst_writer_finish_nif(writer)

  # --- NIF stubs --------------------------------------------------------------

  defp spool_open_nif(_dir, _num_buckets), do: :erlang.nif_error(:nif_not_loaded)

  defp spool_append_block_nif(_writer, _block_id, _base_out, _base_in, _compact_txs),
    do: :erlang.nif_error(:nif_not_loaded)

  defp spool_close_nif(_writer), do: :erlang.nif_error(:nif_not_loaded)

  defp join_bucket_nif(
         _bucket_id,
         _tx_path,
         _in_path,
         _out_sst_path,
         _spends_dir,
         _undo_dir,
         _total_outputs,
         _num_spend_ranges,
         _total_blocks,
         _num_undo_buckets,
         _use_lz4
       ),
       do: :erlang.nif_error(:nif_not_loaded)

  defp sort_spends_range_nif(_in_paths, _out_sst_path, _use_lz4),
    do: :erlang.nif_error(:nif_not_loaded)

  defp sort_undo_bucket_nif(_in_paths, _out_undo_path),
    do: :erlang.nif_error(:nif_not_loaded)

  defp sst_writer_open_nif(_path, _with_bloom, _use_lz4),
    do: :erlang.nif_error(:nif_not_loaded)

  defp sst_writer_put_batch_nif(_writer, _packed_kv_bin),
    do: :erlang.nif_error(:nif_not_loaded)

  defp sst_writer_finish_nif(_writer),
    do: :erlang.nif_error(:nif_not_loaded)
end
