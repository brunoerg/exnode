defmodule Exnode.BulkIBD do
  @moduledoc """
  Libbitcoin-style two-phase parallel bulk milestone ingestion engine (Path B).

  Ingests a milestone-authenticated block stream `1..M` into a fresh canonical
  Exnode store with zero per-block RocksDB lookups, zero WAL amplification, and
  zero LSM L0 compaction during historical sync, producing a **100% byte-identical**
  canonical archive + RocksDB store that hands over seamlessly to `Exnode.Node` /
  `Exnode.Chain.State` for full validation of `M + 1 .. tip`.

  ## Architecture

  * **Phase 1 — Parallel Block Authentication, Pre-Encoding & Partitioned Spooling**
    * Worker pool decodes raw blocks (if binary), cryptographically authenticates
      every block against `params` (`Validation.Block.authenticate_block/4`: PoW,
      Merkle root + CVE-2012-2459, 64-byte leaf check, structural invariants, and
      witness commitment when not witness-omitted), and pre-encodes segment
      payloads (`Archive.pre_encode_block/2`).
    * In-order sequencer verifies strict `prev_hash` linkage from `genesis` to
      `milestone.hash` at `milestone.height`, appends outputs/inputs(/witness)
      segments sequentially (`Archive.Segments`), writes `:locs`/`:blockhash`/
      `"ntx"` batches, streams lightweight per-block metadata to `block_meta.bin`,
      and scatters `(txid -> ids)` and `(prev_txid -> spend)` records into
      power-of-2 partitioned binary spools via `Exnode.BulkIBD.Native`.
  * **Phase 2a — Parallel Bucketed Hash-Join & `:txindex` SST Emission**
    * Across all CPU cores, each bucket `b` is sorted in C by `(txid, block_id,
      tx_pos)`, streamed directly into a RocksDB SST file (`KV.write_sst_from_txindex_file/2`),
      and joined against its corresponding input spool in O(1)-bracketed binary
      search, rejecting missing inputs / out-of-range vouts / invalid intra-block
      ordering and scattering resolved spends into contiguous `output_id` range
      files and block-range undo files.
  * **Phase 2b — Parallel Global Spend Sort (Double-Spend Detection) & Undo Sort**
    * Each contiguous `output_id` range is sorted in C (`sort_spends_range/2`),
      rejecting any global double-spend (`{:error, {:double_spend, output_id}}`),
      and streamed directly into a RocksDB SST file (`KV.write_sst_from_spends_file/2`).
    * Each block-range undo bucket is sorted by `(block_id, in_id)` into framed
      per-block undo lists.
  * **Phase 2c — Atomic Bulk SST Ingest & Canonical Store Finalization**
    * `KV.ingest_external_files!/3` moves all non-overlapping `:txindex` and
      `:spends` SSTs directly into RocksDB (zero WAL, zero memtable, zero L0
      compaction).
    * Resolves any BIP30 duplicate txid `overwritten` outputs against `:spends`
      and the synced `outputs` segment.
    * Streams `block_meta.bin` in lockstep with sorted undo frames to write
      `:blocks`, writes canonical `:headers`, `"headers_count"`, `"archive"` meta,
      and `"validation_provenance"` (`Provenance`), flushes CFs, takes a canonical
      `Snapshot`, closes handles, and marks `Guard` clean-closed.

  On ANY validation, missing-input, double-spend, or I/O error, `flush.lock` is
  NOT released (fail-closed) and temporary spool files are cleaned up.
  """

  alias Exnode.Archive
  alias Exnode.Archive.{Codec, Segments}
  alias Exnode.BulkIBD.Native
  alias Exnode.Chain.{HeaderIndex, Headers, Provenance}
  alias Exnode.ChainParams
  alias Exnode.Codec.{Block, Header}
  alias Exnode.{FdBudget, Script}
  alias Exnode.Store.{Guard, KV, Snapshot}
  alias Exnode.Validation.Block, as: BlockRules
  alias Exnode.Validation.Milestone

  @sparse 64
  @kv_batch_ops 25_000
  @block_write_batch 2_000
  @default_prune_keep 288

  @type stats :: %{
          blocks: non_neg_integer(),
          txs: non_neg_integer(),
          inputs: non_neg_integer(),
          outputs: non_neg_integer(),
          phase1_ms: non_neg_integer(),
          phase2a_ms: non_neg_integer(),
          phase2b_ms: non_neg_integer(),
          phase2c_ms: non_neg_integer(),
          total_ms: non_neg_integer()
        }

  @doc """
  Ingests blocks `1..milestone.height` from `blocks_enum` (each element a
  decoded `%Exnode.Codec.Block{}` or raw block binary) into a fresh canonical
  store at `chain_dir`.

  Returns `{:ok, stats}` or `{:error, reason}`.
  """
  @spec ingest_blocks(Path.t(), ChainParams.t(), Enumerable.t(), term(), keyword()) ::
          {:ok, stats()} | {:error, term()}
  def ingest_blocks(chain_dir, %ChainParams{} = params, blocks_enum, milestone_spec, opts \\ []) do
    with {:ok, %Milestone{} = milestone} <- Milestone.parse(milestone_spec),
         :ok <- validate_milestone_height(milestone),
         {:ok, cfg} <- build_config(milestone, opts) do
      run_pipeline(chain_dir, params, blocks_enum, milestone, cfg, opts)
    end
  end

  defp validate_milestone_height(%Milestone{height: h}) when h >= 1, do: :ok

  defp validate_milestone_height(%Milestone{height: h}),
    do: {:error, {:invalid_milestone_height, h}}

  defp build_config(%Milestone{height: mh}, opts) do
    workers = Keyword.get(opts, :workers, System.schedulers_online()) |> max(1)
    skip_witness? = Keyword.get(opts, :skip_witness, false) == true

    prune_keep =
      if skip_witness? do
        Keyword.get(opts, :prune_keep, @default_prune_keep)
      else
        Keyword.get(opts, :prune_keep)
      end

    wit_cutoff =
      if skip_witness? and is_integer(prune_keep) do
        max(mh - prune_keep, 0)
      else
        if skip_witness?, do: mh, else: -1
      end

    {def_buckets, def_spends, def_undos} = default_partitioning(mh, FdBudget.soft_limit())
    buckets = Keyword.get(opts, :buckets, def_buckets)
    spend_ranges = Keyword.get(opts, :spend_ranges, def_spends)
    undo_buckets = Keyword.get(opts, :undo_buckets, def_undos)

    cond do
      not valid_pow2?(buckets) ->
        {:error, {:invalid_buckets, buckets}}

      not (is_integer(spend_ranges) and spend_ranges >= 1 and spend_ranges <= 256) ->
        {:error, {:invalid_spend_ranges, spend_ranges}}

      not (is_integer(undo_buckets) and undo_buckets >= 1 and undo_buckets <= 256) ->
        {:error, {:invalid_undo_buckets, undo_buckets}}

      true ->
        {:ok,
         %{
           workers: workers,
           skip_witness?: skip_witness?,
           prune_keep: prune_keep,
           wit_cutoff: wit_cutoff,
           buckets: buckets,
           spend_ranges: spend_ranges,
           undo_buckets: undo_buckets,
           snapshot?: Keyword.get(opts, :snapshot, true)
         }}
    end
  end

  defp valid_pow2?(n) when is_integer(n) and n >= 1 and n <= 256 do
    Bitwise.band(n, n - 1) == 0
  end

  defp valid_pow2?(_), do: false

  defp default_partitioning(mh, fd_limit) do
    high_fd? = fd_limit == :infinity or (is_integer(fd_limit) and fd_limit >= 16_384)

    cond do
      mh < 2_000 ->
        {16, 8, 8}

      high_fd? ->
        {256, 64, 64}

      true ->
        {32, 16, 16}
    end
  end

  defp phase2a_concurrency(workers, spend_ranges, undo_buckets) do
    case FdBudget.soft_limit() do
      limit when is_integer(limit) ->
        usable = max(limit - 256, 64)
        per_worker = spend_ranges + undo_buckets + 4
        max(1, min(workers, div(usable, per_worker)))

      _ ->
        workers
    end
  end

  defp run_pipeline(chain_dir, params, blocks_enum, milestone, cfg, opts) do
    t_total0 = System.monotonic_time(:millisecond)
    index_dir = Path.join(chain_dir, "index")
    hot_dir = Path.join(chain_dir, "archive")
    cold_dir = Keyword.get(opts, :cold_dir, hot_dir)
    tmp_dir = Path.join(chain_dir, "bulk_ibd_tmp")

    dirs = %{
      tmp: tmp_dir,
      spools: Path.join(tmp_dir, "spools"),
      tx_sorted: Path.join(tmp_dir, "tx_sorted"),
      spends_raw: Path.join(tmp_dir, "spends_raw"),
      spends_sorted: Path.join(tmp_dir, "spends_sorted"),
      undo_raw: Path.join(tmp_dir, "undo_raw"),
      undo_sorted: Path.join(tmp_dir, "undo_sorted"),
      ssts: Path.join(tmp_dir, "ssts"),
      block_meta: Path.join(tmp_dir, "block_meta.bin")
    }

    File.rm_rf!(tmp_dir)

    for k <- [:spools, :tx_sorted, :spends_raw, :spends_sorted, :undo_raw, :undo_sorted, :ssts],
        do: File.mkdir_p!(Map.fetch!(dirs, k))

    guard = Guard.acquire!(chain_dir, name: "canonical")

    kv_opts =
      [mode: :canonical, guard: guard, ibd_profile: true] ++ Keyword.get(opts, :kv_opts, [])

    {:ok, kv} = KV.open(index_dir, kv_opts)

    seg_opts =
      [segwit_height: params.segwit_height] ++ Keyword.get(opts, :seg_opts, [])

    archive = Archive.open(kv, hot_dir, cold_dir, params.genesis, seg_opts)

    state = %{archive: archive, segs: archive.segs, spool: nil, meta_fd: nil}

    if archive.tip.height != 0 do
      cleanup_on_failure(state, kv, tmp_dir)
      {:error, :store_not_at_genesis}
    else
      try do
        with {:ok, p1, state} <-
               run_phase1(state, kv, params, blocks_enum, milestone, cfg, dirs),
             {:ok, p2a} <- run_phase2a(p1, cfg, dirs),
             {:ok, p2b} <- run_phase2b(p1, p2a, cfg, dirs),
             {:ok, p2c_ms} <- run_phase2c(state, kv, p1, p2a, p2b, milestone, cfg, dirs) do
          finalize_clean!(state, kv, guard, chain_dir, cfg.snapshot?, tmp_dir)

          total_ms = System.monotonic_time(:millisecond) - t_total0

          {:ok,
           %{
             blocks: p1.blocks,
             txs: p2a.txs,
             inputs: p2a.inputs,
             outputs: p1.next.out - 1,
             phase1_ms: p1.elapsed_ms,
             phase2a_ms: p2a.elapsed_ms,
             phase2b_ms: p2b.elapsed_ms,
             phase2c_ms: p2c_ms,
             total_ms: total_ms
           }}
        else
          {:error, reason, failed_state} ->
            cleanup_on_failure(failed_state, kv, tmp_dir)
            {:error, reason}

          {:error, reason} ->
            cleanup_on_failure(state, kv, tmp_dir)
            {:error, reason}
        end
      rescue
        e ->
          cleanup_on_failure(state, kv, tmp_dir)
          reraise e, __STACKTRACE__
      catch
        kind, reason ->
          cleanup_on_failure(state, kv, tmp_dir)
          :erlang.raise(kind, reason, __STACKTRACE__)
      end
    end
  end

  defp cleanup_on_failure(state, kv, tmp_dir) do
    if state.spool, do: Native.spool_close(state.spool)
    if state.meta_fd, do: :file.close(state.meta_fd)

    try do
      Archive.close(%{state.archive | segs: state.segs})
    rescue
      _ -> :ok
    end

    try do
      KV.close(kv)
    rescue
      _ -> :ok
    end

    File.rm_rf(tmp_dir)
    :ok
  end

  defp finalize_clean!(state, kv, guard, chain_dir, snapshot?, tmp_dir) do
    for cf <- [:txindex, :spends, :blocks, :blockhash, :locs, :headers, :meta],
        do: KV.flush(kv, cf)

    if snapshot? do
      Snapshot.take_canonical_from_kv!(kv, chain_dir)
    end

    Archive.close(%{state.archive | segs: state.segs})
    KV.close(kv)
    Guard.mark_clean_close!(guard)
    Guard.release_clean!(guard)
    File.rm_rf!(tmp_dir)
    :ok
  end

  # --- Phase 1: Parallel auth + pre-encode + in-order segments & spools -------

  defp run_phase1(state, kv, params, blocks_enum, milestone, cfg, dirs) do
    t0 = System.monotonic_time(:millisecond)

    with {:ok, spool} <- Native.spool_open(dirs.spools, cfg.buckets),
         {:ok, meta_fd} <-
           :file.open(dirs.block_meta, [:write, :raw, :binary, {:delayed_write, 1_048_576, 500}]) do
      state = %{state | spool: spool, meta_fd: meta_fd}
      gen_entry = HeaderIndex.make_entry(params.genesis.header, nil)

      init_acc = %{
        segs: state.segs,
        next: state.archive.next,
        wseg_max: state.archive.wseg_max,
        prev_entry: gen_entry,
        headers_ops: [],
        kv_ops: [],
        kv_ops_n: 0,
        provenance: Provenance.empty(),
        height: 0
      }

      indexed = Stream.with_index(blocks_enum, 1)

      worker_fun = fn {item, height} ->
        wit_omitted? = height <= cfg.wit_cutoff

        with {:ok, block} <- decode_item(item),
             :ok <-
               BlockRules.authenticate_block(block, %{height: height - 1}, params,
                 check_witness: not wit_omitted?
               ) do
          pre = Archive.pre_encode_block(block, witness_omitted: wit_omitted?)
          header_bin = Header.encode(block.header)
          {:ok, height, block.header, header_bin, pre, wit_omitted?}
        else
          {:error, reason} -> {:error, {:block_auth_failed, height, reason}}
        end
      end

      stream =
        Task.async_stream(indexed, worker_fun,
          max_concurrency: cfg.workers,
          ordered: true,
          timeout: :infinity
        )

      res =
        Enum.reduce_while(stream, {:ok, init_acc}, fn
          {:ok, {:ok, height, header, header_bin, pre, wit_omitted?}}, {:ok, acc} ->
            cond do
              height > milestone.height ->
                {:halt, {:error, {:exceeded_milestone_height, height, milestone.height}}}

              header.prev_hash != acc.prev_entry.hash ->
                {:halt,
                 {:error, {:broken_chain_link, height, header.prev_hash, acc.prev_entry.hash}}}

              true ->
                case append_phase1_block(
                       acc,
                       kv,
                       spool,
                       meta_fd,
                       milestone,
                       height,
                       header,
                       header_bin,
                       pre,
                       wit_omitted?
                     ) do
                  {:ok, acc} -> {:cont, {:ok, acc}}
                  {:error, reason} -> {:halt, {:error, reason}}
                end
            end

          {:ok, {:error, reason}}, _acc ->
            {:halt, {:error, reason}}

          {:exit, reason}, _acc ->
            {:halt, {:error, {:phase1_worker_exit, reason}}}
        end)

      case res do
        {:ok, acc} ->
          state = %{state | segs: acc.segs}

          cond do
            acc.height != milestone.height ->
              {:error, {:incomplete_chain, acc.height, milestone.height}, state}

            acc.prev_entry.hash != milestone.hash ->
              {:error, {:milestone_hash_mismatch, acc.prev_entry.hash, milestone.hash}, state}

            true ->
              if acc.kv_ops != [] do
                :ok = KV.write(kv, Enum.reverse(acc.kv_ops), sync: true)
              end

              :ok = Native.spool_close(spool)
              :ok = :file.close(meta_fd)
              state = %{state | spool: nil, meta_fd: nil}

              Enum.each(acc.segs, fn {_, s} -> :ok = Segments.sync(s) end)

              ends = Map.new(acc.segs, fn {k, s} -> {k, Segments.position(s)} end)

              p1 = %{
                blocks: acc.height,
                next: acc.next,
                ends: ends,
                wseg_max: acc.wseg_max,
                headers_ops: Enum.reverse(acc.headers_ops),
                provenance: acc.provenance,
                elapsed_ms: System.monotonic_time(:millisecond) - t0
              }

              {:ok, p1, state}
          end

        {:error, reason} ->
          {:error, reason, state}
      end
    end
  end

  defp decode_item(%Block{} = b), do: {:ok, b}

  defp decode_item(raw) when is_binary(raw) do
    case Block.decode_exact(raw) do
      {:ok, %Block{} = b} -> {:ok, b}
      {:error, reason} -> {:error, {:decode_failed, reason}}
    end
  end

  defp append_phase1_block(
         acc,
         kv,
         spool,
         meta_fd,
         milestone,
         height,
         header,
         header_bin,
         pre,
         wit_omitted?
       ) do
    id = acc.next.block
    base_out = acc.next.out
    base_in = acc.next.inp

    out_layout =
      Segments.layout_preencoded(pre.outputs_bin, pre.outputs_offs, pre.nouts, base_out, @sparse)

    in_layout =
      Segments.layout_preencoded(pre.inputs_bin, pre.inputs_offs, pre.nins, base_in, @sparse)

    {out_seg, _out_first, out_sparse} = Segments.append_layout(acc.segs.outputs, out_layout)
    {in_seg, _in_first, in_sparse} = Segments.append_layout(acc.segs.inputs, in_layout)

    {wit_seg, wit_sparse, wit_fields, wseg_max} =
      if wit_omitted? do
        {acc.segs.witness, [], %{witness_omitted: true}, acc.wseg_max}
      else
        wit_layout =
          Segments.layout_preencoded(
            pre.witness_bin,
            pre.witness_offs,
            pre.nins,
            base_in,
            @sparse
          )

        {ws, {wseg, _} = wloc, wsp} = Segments.append_layout(acc.segs.witness, wit_layout)

        {ws, wsp, %{wseg: wseg, wloc: wloc},
         Map.update(acc.wseg_max, wseg, height, &max(&1, height))}
      end

    segs = %{outputs: out_seg, inputs: in_seg, witness: wit_seg}

    case Native.spool_append_block(spool, id, base_out, base_in, pre.compact_txs) do
      :ok ->
        meta_term =
          :erlang.term_to_binary(
            {id, header.hash, header_bin, pre.tx_meta_bin, pre.n_tx, base_out, base_in,
             wit_fields}
          )

        :ok = :file.write(meta_fd, <<byte_size(meta_term)::32, meta_term::binary>>)

        entry = HeaderIndex.make_entry(header, acc.prev_entry)
        [hdr_op] = Headers.canonical_ops([entry])

        block_ops =
          [
            {:put, :blockhash, header.hash, <<id::32>>},
            {:put, :meta, "ntx" <> header.hash, <<pre.n_tx::32>>}
          ] ++
            sparse_ops(:outputs, out_sparse) ++
            sparse_ops(:inputs, in_sparse) ++
            sparse_ops(:witness, wit_sparse)

        kv_ops = Enum.reverse(block_ops, acc.kv_ops)
        kv_ops_n = acc.kv_ops_n + length(block_ops)

        {kv_ops, kv_ops_n} =
          if kv_ops_n >= @kv_batch_ops do
            :ok = KV.write(kv, Enum.reverse(kv_ops), sync: true)
            {[], 0}
          else
            {kv_ops, kv_ops_n}
          end

        prov =
          Provenance.record(acc.provenance, height, :milestone, milestone,
            witness_omitted: wit_omitted?
          )

        {:ok,
         %{
           acc
           | segs: segs,
             next: %{block: id + 1, out: base_out + pre.nouts, inp: base_in + pre.nins},
             wseg_max: wseg_max,
             prev_entry: entry,
             headers_ops: [hdr_op | acc.headers_ops],
             kv_ops: kv_ops,
             kv_ops_n: kv_ops_n,
             provenance: prov,
             height: height
         }}

      {:error, reason} ->
        {:error, {:spool_append_failed, height, reason}}
    end
  end

  defp sparse_ops(kind, sparse) do
    for {id, loc} <- sparse,
        do: {:put, :locs, Codec.loc_key(kind, div(id, @sparse)), Codec.pack_loc(loc)}
  end

  # --- Phase 2a: Parallel bucket hash-join & :txindex SST emission ------------

  defp run_phase2a(p1, cfg, dirs) do
    t0 = System.monotonic_time(:millisecond)
    total_outputs = p1.next.out
    total_blocks = p1.next.block
    conc = phase2a_concurrency(cfg.workers, cfg.spend_ranges, cfg.undo_buckets)

    worker_fun = fn b ->
      tag = pad3(b)
      tx_in = Path.join(dirs.spools, "tx_#{tag}.bin")
      in_in = Path.join(dirs.spools, "in_#{tag}.bin")
      tx_sorted = Path.join(dirs.tx_sorted, "tx_#{tag}.bin")
      tx_sst = Path.join(dirs.ssts, "tx_#{tag}.sst")

      with {:ok, n_txs, n_ins, dups} <-
             Native.join_bucket(
               b,
               tx_in,
               in_in,
               tx_sorted,
               dirs.spends_raw,
               dirs.undo_raw,
               total_outputs,
               cfg.spend_ranges,
               total_blocks,
               cfg.undo_buckets
             ),
           {:ok, sst_count} <- KV.write_sst_from_txindex_file(tx_sorted, tx_sst) do
        File.rm(tx_in)
        File.rm(in_in)
        File.rm(tx_sorted)

        {:ok,
         %{bucket: b, txs: n_txs, inputs: n_ins, dups: dups, sst: if(sst_count > 0, do: tx_sst)}}
      end
    end

    results =
      0..(cfg.buckets - 1)
      |> Task.async_stream(worker_fun, max_concurrency: conc, ordered: true, timeout: :infinity)
      |> Enum.reduce_while({:ok, %{txs: 0, inputs: 0, dups: [], tx_ssts: []}}, fn
        {:ok, {:ok, r}}, {:ok, acc} ->
          ssts = if r.sst, do: [r.sst | acc.tx_ssts], else: acc.tx_ssts

          {:cont,
           {:ok,
            %{
              acc
              | txs: acc.txs + r.txs,
                inputs: acc.inputs + r.inputs,
                dups: r.dups ++ acc.dups,
                tx_ssts: ssts
            }}}

        {:ok, {:error, reason}}, _acc ->
          {:halt, {:error, reason}}

        {:exit, reason}, _acc ->
          {:halt, {:error, {:phase2a_worker_exit, reason}}}
      end)

    case results do
      {:ok, acc} ->
        {:ok,
         %{
           txs: acc.txs,
           inputs: acc.inputs,
           dups: acc.dups,
           tx_ssts: Enum.reverse(acc.tx_ssts),
           elapsed_ms: System.monotonic_time(:millisecond) - t0
         }}

      {:error, _} = err ->
        err
    end
  end

  # --- Phase 2b: Parallel spend range sort (double-spend check) & undo sort ---

  defp run_phase2b(_p1, _p2a, cfg, dirs) do
    t0 = System.monotonic_time(:millisecond)

    spend_jobs =
      for r <- 0..(cfg.spend_ranges - 1) do
        {:spend, r}
      end

    undo_jobs =
      for u <- 0..(cfg.undo_buckets - 1) do
        {:undo, u}
      end

    worker_fun = fn
      {:spend, r} ->
        tag = pad3(r)
        pattern = Path.join(dirs.spends_raw, "sp_r#{tag}_b*.bin")
        in_files = Path.wildcard(pattern) |> Enum.sort()
        sp_sorted = Path.join(dirs.spends_sorted, "sp_#{tag}.bin")
        sp_sst = Path.join(dirs.ssts, "sp_#{tag}.sst")

        with {:ok, count} <- Native.sort_spends_range(in_files, sp_sorted),
             {:ok, sst_count} <- KV.write_sst_from_spends_file(sp_sorted, sp_sst) do
          Enum.each(in_files, &File.rm/1)
          File.rm(sp_sorted)
          {:ok, {:spend, r, count, if(sst_count > 0, do: sp_sst)}}
        end

      {:undo, u} ->
        tag = pad3(u)
        pattern = Path.join(dirs.undo_raw, "un_r#{tag}_b*.bin")
        in_files = Path.wildcard(pattern) |> Enum.sort()
        un_sorted = Path.join(dirs.undo_sorted, "un_#{tag}.bin")

        with {:ok, n_blocks} <- Native.sort_undo_bucket(in_files, un_sorted) do
          Enum.each(in_files, &File.rm/1)
          {:ok, {:undo, u, n_blocks, un_sorted}}
        end
    end

    results =
      (spend_jobs ++ undo_jobs)
      |> Task.async_stream(worker_fun,
        max_concurrency: cfg.workers,
        ordered: true,
        timeout: :infinity
      )
      |> Enum.reduce_while({:ok, %{sp_ssts: [], undo_files: []}}, fn
        {:ok, {:ok, {:spend, _r, _count, sst}}}, {:ok, acc} ->
          ssts = if sst, do: [sst | acc.sp_ssts], else: acc.sp_ssts
          {:cont, {:ok, %{acc | sp_ssts: ssts}}}

        {:ok, {:ok, {:undo, _u, _n, path}}}, {:ok, acc} ->
          {:cont, {:ok, %{acc | undo_files: [path | acc.undo_files]}}}

        {:ok, {:error, reason}}, _acc ->
          {:halt, {:error, reason}}

        {:exit, reason}, _acc ->
          {:halt, {:error, {:phase2b_worker_exit, reason}}}
      end)

    case results do
      {:ok, acc} ->
        {:ok,
         %{
           sp_ssts: Enum.reverse(acc.sp_ssts),
           undo_files: Enum.reverse(acc.undo_files),
           elapsed_ms: System.monotonic_time(:millisecond) - t0
         }}

      {:error, _} = err ->
        err
    end
  end

  # --- Phase 2c: Bulk SST ingest, BIP30 overwritten, :blocks & final meta -----

  defp run_phase2c(state, kv, p1, p2a, p2b, _milestone, _cfg, dirs) do
    t0 = System.monotonic_time(:millisecond)

    :ok = KV.ingest_external_files!(kv, :txindex, p2a.tx_ssts, move_files: true)
    :ok = KV.ingest_external_files!(kv, :spends, p2b.sp_ssts, move_files: true)

    overwritten_by_block =
      resolve_bip30_overwritten(kv, state.archive.readers.outputs, p2a.dups)

    :ok =
      write_blocks_from_streams(
        kv,
        dirs.block_meta,
        p2b.undo_files,
        overwritten_by_block
      )

    # `meta.overwritten` tracks coins permanently lost ONLY after a reorg
    # disconnects a BIP30-overwriting block; on a linear forward chain every
    # overwrite lives solely on its block's `rec.overwritten`.
    meta_fields = %{
      format_version: Archive.format_version(),
      next: p1.next,
      ends: p1.ends,
      tip: p1.blocks,
      wpruned: -1,
      wseg_max: p1.wseg_max,
      overwritten: []
    }

    final_ops =
      p1.headers_ops ++
        [
          {:put, :meta, Headers.headers_count_key(), <<p1.blocks::32>>},
          Provenance.encode_op(p1.provenance),
          {:put, :meta, "archive", :erlang.term_to_binary(meta_fields)}
        ]

    :ok = KV.write(kv, final_ops, sync: true)

    {:ok, System.monotonic_time(:millisecond) - t0}
  end

  defp resolve_bip30_overwritten(_kv, _out_reader, []), do: %{}

  defp resolve_bip30_overwritten(kv, out_reader, dups) do
    # For each BIP30 duplicate occurrence `{block_id, prev_base_out, prev_n_out, new_n_out}`,
    # live outputs in `0..min(prev_n_out, new_n_out)-1` that were neither spent before
    # `block_id` nor unspendable (OP_RETURN) become `rec.overwritten`.
    # Phase 2a gathers `dups` in bucket completion order; sorting makes each
    # block's list ascending and the same on every run.
    dups
    |> Enum.sort()
    |> Enum.reduce(%{}, fn {block_id, prev_base_out, prev_n_out, new_n_out}, acc ->
      limit = min(prev_n_out, new_n_out)

      ov =
        for v <- 0..(limit - 1)//1,
            out_id = prev_base_out + v,
            not spent_before?(kv, out_id, block_id),
            not unspendable_output?(kv, out_reader, out_id),
            do: out_id

      if ov == [] do
        acc
      else
        Map.update(acc, block_id, ov, &(&1 ++ ov))
      end
    end)
  end

  defp spent_before?(kv, out_id, block_id) do
    case KV.get(kv, :spends, <<out_id::64>>) do
      {:ok, <<spend_block::32, _in_id::64>>} -> spend_block < block_id
      :not_found -> false
    end
  end

  defp unspendable_output?(kv, out_reader, out_id) do
    {:ok, loc_bin} = KV.get(kv, :locs, Codec.loc_key(:outputs, div(out_id, @sparse)))
    loc = Codec.unpack_loc(loc_bin)
    {_val, spk} = Segments.read_nth(out_reader, loc, rem(out_id, @sparse), &Codec.decode_output/1)
    Script.unspendable?(spk)
  end

  # --- Streaming merge of block_meta.bin + sorted undo files -> :blocks CF ----

  defp write_blocks_from_streams(kv, block_meta_path, undo_files, overwritten_by_block) do
    {:ok, mfd} =
      :file.open(block_meta_path, [:read, :raw, :binary, {:read_ahead, 2 * 1024 * 1024}])

    undo_cursor = undo_cursor_init(undo_files)

    try do
      stream_write_blocks(kv, mfd, undo_cursor, overwritten_by_block, [], 0)
    after
      :file.close(mfd)
      undo_cursor_close(undo_cursor)
    end
  end

  defp stream_write_blocks(kv, mfd, undo_cursor, ov_map, batch, batch_n) do
    case :file.read(mfd, 4) do
      :eof ->
        if batch != [], do: :ok = KV.write(kv, Enum.reverse(batch), sync: true)
        :ok

      {:ok, <<len::32>>} ->
        {:ok, bin} = :file.read(mfd, len)

        {id, hash, header_bin, tx_meta_bin, n_tx, base_out, base_in, wit_fields} =
          :erlang.binary_to_term(bin)

        {undo, undo_cursor} = undo_cursor_take(undo_cursor, id)
        overwritten = Map.get(ov_map, id, [])

        rec =
          Map.merge(
            %{
              hash: hash,
              header: header_bin,
              height: id,
              prev_id: id - 1,
              base_out: base_out,
              base_in: base_in,
              txs: :erlang.binary_to_term(tx_meta_bin),
              n_tx: n_tx,
              undo: undo,
              overwritten: overwritten
            },
            wit_fields
          )

        op = {:put, :blocks, <<id::32>>, :erlang.term_to_binary(rec)}
        batch = [op | batch]
        batch_n = batch_n + 1

        if batch_n >= @block_write_batch do
          :ok = KV.write(kv, Enum.reverse(batch), sync: true)
          stream_write_blocks(kv, mfd, undo_cursor, ov_map, [], 0)
        else
          stream_write_blocks(kv, mfd, undo_cursor, ov_map, batch, batch_n)
        end
    end
  end

  defp undo_cursor_init(paths) do
    undo_cursor_advance(%{fd: nil, rest: paths, next: :eof})
  end

  defp undo_cursor_close(%{fd: nil}), do: :ok
  defp undo_cursor_close(%{fd: fd}), do: :file.close(fd)

  defp undo_cursor_take(%{next: {block_id, ids}} = cur, block_id) do
    {ids, undo_cursor_advance(cur)}
  end

  defp undo_cursor_take(cur, _block_id), do: {[], cur}

  defp undo_cursor_advance(%{fd: nil, rest: []} = cur), do: %{cur | next: :eof}

  defp undo_cursor_advance(%{fd: nil, rest: [path | rest]}) do
    {:ok, fd} = :file.open(path, [:read, :raw, :binary, {:read_ahead, 1_048_576}])
    undo_cursor_advance(%{fd: fd, rest: rest, next: :eof})
  end

  defp undo_cursor_advance(%{fd: fd, rest: rest}) do
    case :file.read(fd, 8) do
      :eof ->
        :file.close(fd)
        undo_cursor_advance(%{fd: nil, rest: rest, next: :eof})

      {:ok, <<block_id::32, count::32>>} ->
        {:ok, ids_bin} = :file.read(fd, count * 8)
        ids = for <<out_id::64 <- ids_bin>>, do: out_id
        %{fd: fd, rest: rest, next: {block_id, ids}}
    end
  end

  defp pad3(n) when n < 10, do: "00#{n}"
  defp pad3(n) when n < 100, do: "0#{n}"
  defp pad3(n), do: "#{n}"
end
