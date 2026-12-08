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
      tx_pos)`, streamed directly into a RocksDB SST file in C++ (`rocksdb::SstFileWriter`),
      and joined against its corresponding input spool in O(1)-bracketed binary
      search, rejecting missing inputs / out-of-range vouts / invalid intra-block
      ordering and scattering resolved spends into contiguous `output_id` range
      files and block-range undo files.
  * **Phase 2b — Parallel Global Spend Sort (Double-Spend Detection) & Undo Sort**
    * Each contiguous `output_id` range is sorted in C (`sort_spends_range/2`),
      rejecting any global double-spend (`{:error, {:double_spend, output_id}}`),
      and streamed directly into a RocksDB SST file in C++ (`rocksdb::SstFileWriter`).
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
  @block_sst_batch 256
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
    with {:ok, session} <- open_session(chain_dir, params, milestone_spec, opts) do
      stream_into_session(session, blocks_enum)
    end
  end

  @doc """
  Opens a streaming BulkIBD Phase 1 session on a fresh canonical store at
  `chain_dir`. Callers feed authenticated pre-encoded blocks in height order
  `1..milestone.height` via `append_session_block/6`, then call
  `finish_session/1` to execute Phase 2 (parallel bucket join, double-spend
  check, SST bulk ingest, snapshot, and clean close) or `abort_session/1` on
  error (fail-closed: `flush.lock` is retained).
  """
  @spec open_session(Path.t(), ChainParams.t(), term(), keyword()) ::
          {:ok, map()} | {:error, term()}
  def open_session(chain_dir, %ChainParams{} = params, milestone_spec, opts \\ []) do
    with {:ok, %Milestone{} = milestone} <- Milestone.parse(milestone_spec),
         :ok <- validate_milestone_height(milestone),
         {:ok, cfg} <- build_config(milestone, opts) do
      do_open_session(chain_dir, params, milestone, cfg, opts)
    end
  end

  @doc """
  Appends one authenticated, pre-encoded block at `height` (`session.height + 1`)
  to an open Phase 1 session.

  Returns `{:ok, session, flushed_hashes}` (where `flushed_hashes` are block
  hashes whose `:blockhash` rows were just flushed to `kv`) or `{:error, reason}`.
  """
  @spec append_session_block(
          map(),
          pos_integer(),
          Header.t(),
          binary(),
          map(),
          boolean()
        ) :: {:ok, map(), [binary()]} | {:error, term()}
  def append_session_block(session, height, header, header_bin, pre, wit_omitted?) do
    cond do
      height > session.milestone.height ->
        {:error, {:exceeded_milestone_height, height, session.milestone.height}}

      height != session.height + 1 ->
        {:error, {:out_of_order_height, height, session.height + 1}}

      header.prev_hash != session.prev_entry.hash ->
        {:error, {:broken_chain_link, height, header.prev_hash, session.prev_entry.hash}}

      true ->
        do_append_session_block(session, height, header, header_bin, pre, wit_omitted?)
    end
  end

  @doc """
  Closes Phase 1 on the process that called `open_session/4` (flushing final
  `:blockhash`/`:locs` ops, closing spools and `block_meta.bin`, syncing and
  closing all archive segments and readers) and returns a process-independent
  `{:ok, phase1_bundle}` ready to hand off to `finish_phase2/1` on any process.
  """
  @spec close_phase1_session(map()) :: {:ok, map()} | {:error, term()}
  def close_phase1_session(session) do
    cond do
      session.height != session.milestone.height ->
        abort_session(session)
        {:error, {:incomplete_chain, session.height, session.milestone.height}}

      session.prev_entry.hash != session.milestone.hash ->
        abort_session(session)
        {:error, {:milestone_hash_mismatch, session.prev_entry.hash, session.milestone.hash}}

      true ->
        try do
          if session.kv_ops != [] do
            :ok = KV.write(session.kv, Enum.reverse(session.kv_ops), sync: true)
          end

          :ok = Native.spool_close(session.spool)
          if session.meta_fd, do: :ok = :file.close(session.meta_fd)

          session = %{
            session
            | spool: nil,
              meta_fd: nil,
              meta_bucket: -1,
              kv_ops: [],
              kv_ops_n: 0
          }

          Enum.each(session.segs, fn {_, s} -> :ok = Segments.sync(s) end)
          ends = Map.new(session.segs, fn {k, s} -> {k, Segments.position(s)} end)

          Archive.close(%{session.archive | segs: session.segs})

          p1 = %{
            blocks: session.height,
            next: session.next,
            ends: ends,
            wseg_max: session.wseg_max,
            headers_ops: Enum.reverse(session.headers_ops),
            provenance: session.provenance,
            elapsed_ms: System.monotonic_time(:millisecond) - session.t_p1_0
          }

          {:ok,
           %{
             chain_dir: session.chain_dir,
             hot_dir: session.hot_dir,
             milestone: session.milestone,
             cfg: session.cfg,
             dirs: session.dirs,
             guard: session.guard,
             kv: session.kv,
             p1: p1,
             t_total0: session.t_total0
           }}
        rescue
          e ->
            abort_session(session)
            reraise e, __STACKTRACE__
        catch
          kind, reason ->
            abort_session(session)
            :erlang.raise(kind, reason, __STACKTRACE__)
        end
    end
  end

  @doc """
  Executes Phase 2a, 2b, 2c, canonical snapshot, and clean `Guard` release on
  a `phase1_bundle` returned by `close_phase1_session/1`. Safe to call from any
  process. On any failure, closes `kv`, removes temp files, and retains
  `flush.lock` (fail-closed).
  """
  @spec finish_phase2(map()) :: {:ok, stats()} | {:error, term()}
  def finish_phase2(bundle) do
    %{
      chain_dir: chain_dir,
      hot_dir: hot_dir,
      milestone: milestone,
      cfg: cfg,
      dirs: dirs,
      guard: guard,
      kv: kv,
      p1: p1,
      t_total0: t_total0
    } = bundle

    try do
      with {:ok, p2a} <- run_phase2a(p1, cfg, dirs),
           {:ok, p2b} <- run_phase2b(p1, p2a, cfg, dirs),
           {:ok, p2c_ms} <- run_phase2c(hot_dir, guard, kv, p1, p2a, p2b, milestone, cfg, dirs) do
        finalize_clean_kv!(kv, guard, chain_dir, cfg.snapshot?, dirs.tmp)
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
        {:error, reason} ->
          abort_phase2(bundle)
          {:error, reason}
      end
    rescue
      e ->
        abort_phase2(bundle)
        reraise e, __STACKTRACE__
    catch
      kind, reason ->
        abort_phase2(bundle)
        :erlang.raise(kind, reason, __STACKTRACE__)
    end
  end

  @doc "Fail-closed cleanup for a `phase1_bundle` if Phase 2 is aborted."
  @spec abort_phase2(map()) :: :ok
  def abort_phase2(%{kv: kv, dirs: %{tmp: tmp_dir}}) do
    try do
      KV.close(kv)
    rescue
      _ -> :ok
    end

    File.rm_rf(tmp_dir)
    :ok
  end

  @doc """
  Finalizes Phase 1 and executes Phase 2a, 2b, 2c, canonical snapshot, and
  clean `Guard` release on the current process.
  """
  @spec finish_session(map()) :: {:ok, stats()} | {:error, term()}
  def finish_session(session) do
    with {:ok, bundle} <- close_phase1_session(session) do
      finish_phase2(bundle)
    end
  end

  @doc """
  Fail-closed cleanup for an aborted Phase 1/2 session: closes open handles and
  removes temporary spool files while retaining `flush.lock`.
  """
  @spec abort_session(map()) :: :ok
  def abort_session(session) do
    cleanup_on_failure(session, session.kv, session.dirs.tmp)
  end

  defp stream_into_session(session, blocks_enum) do
    params = session.params
    cfg = session.cfg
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

    try do
      res =
        Enum.reduce_while(stream, {:ok, session}, fn
          {:ok, {:ok, height, header, header_bin, pre, wit_omitted?}}, {:ok, s} ->
            case append_session_block(s, height, header, header_bin, pre, wit_omitted?) do
              {:ok, s, _flushed} -> {:cont, {:ok, s}}
              {:error, reason} -> {:halt, {:error, reason, s}}
            end

          {:ok, {:error, reason}}, {:ok, s} ->
            {:halt, {:error, reason, s}}

          {:exit, reason}, {:ok, s} ->
            {:halt, {:error, {:phase1_worker_exit, reason}, s}}
        end)

      case res do
        {:ok, s} ->
          finish_session(s)

        {:error, reason, s} ->
          abort_session(s)
          {:error, reason}
      end
    rescue
      e ->
        abort_session(session)
        reraise e, __STACKTRACE__
    catch
      kind, reason ->
        abort_session(session)
        :erlang.raise(kind, reason, __STACKTRACE__)
    end
  end

  defp do_open_session(chain_dir, params, milestone, cfg, opts) do
    t_total0 = System.monotonic_time(:millisecond)
    index_dir = Path.join(chain_dir, "index")
    hot_dir = Path.join(chain_dir, "archive")
    cold_dir = Keyword.get(opts, :cold_dir, hot_dir)
    tmp_dir = Path.join(chain_dir, "bulk_ibd_tmp")

    dirs = %{
      tmp: tmp_dir,
      spools: Path.join(tmp_dir, "spools"),
      spends_raw: Path.join(tmp_dir, "spends_raw"),
      undo_raw: Path.join(tmp_dir, "undo_raw"),
      undo_sorted: Path.join(tmp_dir, "undo_sorted"),
      block_meta: Path.join(tmp_dir, "block_meta"),
      ssts: Path.join(tmp_dir, "ssts")
    }

    File.rm_rf!(tmp_dir)

    for k <- [:spools, :spends_raw, :undo_raw, :undo_sorted, :block_meta, :ssts],
        do: File.mkdir_p!(Map.fetch!(dirs, k))

    guard = Guard.acquire!(chain_dir, name: "canonical")

    # BulkIBD performs zero RocksDB reads during Phase 1 & Phase 2a/2b, so keep
    # block_cache_bytes slim (64 MiB); Exnode.Node opens with the full cache on handover.
    kv_opts =
      [
        mode: :canonical,
        guard: guard,
        ibd_profile: true,
        block_cache_bytes: 64 * 1024 * 1024
      ] ++ Keyword.get(opts, :kv_opts, [])

    {:ok, kv} = KV.open(index_dir, kv_opts)

    seg_opts =
      [segwit_height: params.segwit_height, cache_bytes: 0] ++ Keyword.get(opts, :seg_opts, [])

    archive = Archive.open(kv, hot_dir, cold_dir, params.genesis, seg_opts)

    base = %{
      chain_dir: chain_dir,
      hot_dir: hot_dir,
      params: params,
      milestone: milestone,
      cfg: cfg,
      dirs: dirs,
      guard: guard,
      kv: kv,
      archive: archive,
      segs: archive.segs,
      spool: nil,
      meta_fd: nil,
      meta_bucket: -1
    }

    if archive.tip.height != 0 do
      abort_session(base)
      {:error, :store_not_at_genesis}
    else
      case Native.spool_open(dirs.spools, cfg.buckets) do
        {:ok, spool} ->
          gen_entry = HeaderIndex.make_entry(params.genesis.header, nil)

          {:ok,
           Map.merge(base, %{
             spool: spool,
             meta_fd: nil,
             meta_bucket: -1,
             next: archive.next,
             wseg_max: archive.wseg_max,
             prev_entry: gen_entry,
             headers_ops: [],
             kv_ops: [],
             kv_ops_n: 0,
             unflushed_hashes: [],
             provenance: Provenance.empty(),
             height: 0,
             txs_spooled: 0,
             t_total0: t_total0,
             t_p1_0: System.monotonic_time(:millisecond)
           })}

        {:error, reason} ->
          abort_session(base)
          {:error, reason}
      end
    end
  end

  defp do_append_session_block(session, height, header, header_bin, pre, wit_omitted?) do
    id = session.next.block
    base_out = session.next.out
    base_in = session.next.inp

    out_layout =
      Segments.layout_preencoded(pre.outputs_bin, pre.outputs_offs, pre.nouts, base_out, @sparse)

    in_layout =
      Segments.layout_preencoded(pre.inputs_bin, pre.inputs_offs, pre.nins, base_in, @sparse)

    {out_seg, _out_first, out_sparse} = Segments.append_layout(session.segs.outputs, out_layout)
    {in_seg, _in_first, in_sparse} = Segments.append_layout(session.segs.inputs, in_layout)

    {wit_seg, wit_sparse, wit_fields, wseg_max} =
      if wit_omitted? do
        {session.segs.witness, [], %{witness_omitted: true}, session.wseg_max}
      else
        wit_layout =
          Segments.layout_preencoded(
            pre.witness_bin,
            pre.witness_offs,
            pre.nins,
            base_in,
            @sparse
          )

        {ws, {wseg, _} = wloc, wsp} = Segments.append_layout(session.segs.witness, wit_layout)

        {ws, wsp, %{wseg: wseg, wloc: wloc},
         Map.update(session.wseg_max, wseg, height, &max(&1, height))}
      end

    segs = %{outputs: out_seg, inputs: in_seg, witness: wit_seg}

    case Native.spool_append_block(session.spool, id, base_out, base_in, pre.compact_txs) do
      :ok ->
        u = undo_bucket_for(id, session.milestone.height + 1, session.cfg.undo_buckets)
        {meta_fd, meta_bucket} = ensure_meta_bucket_fd!(session, u)

        meta_term =
          :erlang.term_to_binary(
            {id, header.hash, header_bin, pre.tx_meta_bin, pre.n_tx, base_out, base_in,
             wit_fields}
          )

        :ok = :file.write(meta_fd, <<byte_size(meta_term)::32, meta_term::binary>>)

        entry = HeaderIndex.make_entry(header, session.prev_entry)
        [hdr_op] = Headers.canonical_ops([entry])

        block_ops =
          [
            {:put, :blockhash, header.hash, <<id::32>>},
            {:put, :meta, "ntx" <> header.hash, <<pre.n_tx::32>>},
            {:put, :meta, "ci" <> <<id::32>>, <<height::32, id - 1::32, pre.n_tx::32>>}
          ] ++
            sparse_ops(:outputs, out_sparse) ++
            sparse_ops(:inputs, in_sparse) ++
            sparse_ops(:witness, wit_sparse)

        kv_ops = Enum.reverse(block_ops, session.kv_ops)
        kv_ops_n = session.kv_ops_n + length(block_ops)
        unflushed = [header.hash | session.unflushed_hashes]

        {kv_ops, kv_ops_n, unflushed, flushed_hashes} =
          if kv_ops_n >= @kv_batch_ops do
            :ok = KV.write(session.kv, Enum.reverse(kv_ops), sync: true)
            {[], 0, [], unflushed}
          else
            {kv_ops, kv_ops_n, unflushed, []}
          end

        prov =
          Provenance.record(session.provenance, height, :milestone, session.milestone,
            witness_omitted: wit_omitted?
          )

        session = %{
          session
          | segs: segs,
            meta_fd: meta_fd,
            meta_bucket: meta_bucket,
            next: %{block: id + 1, out: base_out + pre.nouts, inp: base_in + pre.nins},
            wseg_max: wseg_max,
            prev_entry: entry,
            headers_ops: [hdr_op | session.headers_ops],
            kv_ops: kv_ops,
            kv_ops_n: kv_ops_n,
            unflushed_hashes: unflushed,
            provenance: prov,
            height: height,
            txs_spooled: session.txs_spooled + pre.n_tx
        }

        {:ok, session, flushed_hashes}

      {:error, reason} ->
        {:error, {:spool_append_failed, height, reason}}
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
        {256, 128, 64}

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

  defp finalize_clean_kv!(kv, guard, chain_dir, snapshot?, tmp_dir) do
    for cf <- [:txindex, :spends, :blocks, :blockhash, :locs, :headers, :meta],
        do: KV.flush(kv, cf)

    if snapshot? do
      Snapshot.take_canonical_from_kv!(kv, chain_dir)
    end

    KV.close(kv)
    Guard.mark_clean_close!(guard)
    Guard.release_clean!(guard)
    File.rm_rf!(tmp_dir)
    :ok
  end

  defp decode_item(%Block{} = b), do: {:ok, b}

  defp decode_item(raw) when is_binary(raw) do
    case Block.decode_exact(raw) do
      {:ok, %Block{} = b} -> {:ok, b}
      {:error, reason} -> {:error, {:decode_failed, reason}}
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
    use_lz4 = if KV.compression() == :lz4, do: 1, else: 0
    aborted = :atomics.new(1, [])

    worker_fun = fn b ->
      if :atomics.get(aborted, 1) == 1 do
        {:error, :aborted}
      else
        tag = pad3(b)
        tx_in = Path.join(dirs.spools, "tx_#{tag}.bin")
        in_in = Path.join(dirs.spools, "in_#{tag}.bin")
        tx_sst = Path.join(dirs.ssts, "tx_#{tag}.sst")

        case Native.join_bucket(
               b,
               tx_in,
               in_in,
               tx_sst,
               dirs.spends_raw,
               dirs.undo_raw,
               total_outputs,
               cfg.spend_ranges,
               total_blocks,
               cfg.undo_buckets,
               use_lz4
             ) do
          {:ok, n_txs, n_ins, dups} ->
            File.rm(tx_in)
            File.rm(in_in)

            {:ok,
             %{bucket: b, txs: n_txs, inputs: n_ins, dups: dups, sst: if(n_txs > 0, do: tx_sst)}}

          {:error, _} = err ->
            :atomics.put(aborted, 1, 1)
            err
        end
      end
    end

    results =
      0..(cfg.buckets - 1)
      |> Task.async_stream(worker_fun, max_concurrency: conc, ordered: false, timeout: :infinity)
      |> Enum.reduce({:ok, %{txs: 0, inputs: 0, dups: [], tx_ssts: %{}}}, fn
        {:ok, {:ok, r}}, {:ok, acc} ->
          ssts = if r.sst, do: Map.put(acc.tx_ssts, r.bucket, r.sst), else: acc.tx_ssts

          {:ok,
           %{
             acc
             | txs: acc.txs + r.txs,
               inputs: acc.inputs + r.inputs,
               dups: r.dups ++ acc.dups,
               tx_ssts: ssts
           }}

        {:ok, {:error, :aborted}}, {:error, _} = err ->
          err

        {:ok, {:error, reason}}, {:ok, _} ->
          :atomics.put(aborted, 1, 1)
          {:error, reason}

        {:exit, reason}, {:ok, _} ->
          :atomics.put(aborted, 1, 1)
          {:error, {:phase2a_worker_exit, reason}}

        _, {:error, _} = err ->
          err
      end)

    case results do
      {:ok, acc} ->
        ordered_ssts =
          acc.tx_ssts
          |> Enum.sort_by(&elem(&1, 0))
          |> Enum.map(&elem(&1, 1))

        {:ok,
         %{
           txs: acc.txs,
           inputs: acc.inputs,
           dups: acc.dups,
           tx_ssts: ordered_ssts,
           elapsed_ms: System.monotonic_time(:millisecond) - t0
         }}

      {:error, _} = err ->
        err
    end
  end

  # --- Phase 2b: Parallel spend range sort (double-spend check) & undo sort ---

  defp run_phase2b(_p1, _p2a, cfg, dirs) do
    t0 = System.monotonic_time(:millisecond)
    use_lz4 = if KV.compression() == :lz4, do: 1, else: 0
    aborted = :atomics.new(1, [])

    spend_jobs =
      for r <- (cfg.spend_ranges - 1)..0//-1 do
        {:spend, r}
      end

    # Schedule late (heaviest) undo buckets first with `ordered: false` so no
    # heavy bucket becomes a single-core tail straggler.
    undo_jobs =
      for u <- (cfg.undo_buckets - 1)..0//-1 do
        {:undo, u}
      end

    worker_fun = fn job ->
      if :atomics.get(aborted, 1) == 1 do
        {:error, :aborted}
      else
        res =
          case job do
            {:spend, r} ->
              tag = pad3(r)
              pattern = Path.join(dirs.spends_raw, "sp_r#{tag}_b*.bin")
              in_files = Path.wildcard(pattern) |> Enum.sort()
              sp_sst = Path.join(dirs.ssts, "sp_#{tag}.sst")

              with {:ok, count} <- Native.sort_spends_range(in_files, sp_sst, use_lz4) do
                Enum.each(in_files, &File.rm/1)
                {:ok, {:spend, r, count, if(count > 0, do: sp_sst)}}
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

        if match?({:error, _}, res), do: :atomics.put(aborted, 1, 1)
        res
      end
    end

    results =
      (undo_jobs ++ spend_jobs)
      |> Task.async_stream(worker_fun,
        max_concurrency: cfg.workers,
        ordered: false,
        timeout: :infinity
      )
      |> Enum.reduce({:ok, %{sp_ssts: %{}, undo_files: %{}}}, fn
        {:ok, {:ok, {:spend, r, _count, sst}}}, {:ok, acc} ->
          ssts = if sst, do: Map.put(acc.sp_ssts, r, sst), else: acc.sp_ssts
          {:ok, %{acc | sp_ssts: ssts}}

        {:ok, {:ok, {:undo, u, _n, path}}}, {:ok, acc} ->
          {:ok, %{acc | undo_files: Map.put(acc.undo_files, u, path)}}

        {:ok, {:error, :aborted}}, {:error, _} = err ->
          err

        {:ok, {:error, reason}}, {:ok, _} ->
          :atomics.put(aborted, 1, 1)
          {:error, reason}

        {:exit, reason}, {:ok, _} ->
          :atomics.put(aborted, 1, 1)
          {:error, {:phase2b_worker_exit, reason}}

        _, {:error, _} = err ->
          err
      end)

    case results do
      {:ok, acc} ->
        ordered_sp_ssts =
          acc.sp_ssts
          |> Enum.sort_by(&elem(&1, 0))
          |> Enum.map(&elem(&1, 1))

        ordered_undo =
          acc.undo_files
          |> Enum.sort_by(&elem(&1, 0))
          |> Enum.map(&elem(&1, 1))

        {:ok,
         %{
           sp_ssts: ordered_sp_ssts,
           undo_files: ordered_undo,
           elapsed_ms: System.monotonic_time(:millisecond) - t0
         }}

      {:error, _} = err ->
        err
    end
  end

  # --- Phase 2c: Bulk SST ingest, BIP30 overwritten, :blocks & final meta -----

  defp run_phase2c(hot_dir, guard, kv, p1, p2a, p2b, _milestone, cfg, dirs) do
    t0 = System.monotonic_time(:millisecond)
    use_lz4 = if KV.compression() == :lz4, do: 1, else: 0

    :ok = KV.ingest_external_files!(kv, :txindex, p2a.tx_ssts, move_files: true)
    :ok = KV.ingest_external_files!(kv, :spends, p2b.sp_ssts, move_files: true)

    overwritten_by_block =
      if p2a.dups == [] do
        %{}
      else
        out_reader = Segments.open_reader(hot_dir, :outputs, guard)

        try do
          resolve_bip30_overwritten(kv, out_reader, p2a.dups)
        after
          Segments.close_reader(out_reader)
        end
      end

    with {:ok, blocks_ssts} <-
           build_blocks_ssts_parallel(
             dirs,
             p2b.undo_files,
             overwritten_by_block,
             cfg,
             use_lz4
           ),
         {:ok, headers_ssts} <-
           build_headers_sst(dirs, p1.headers_ops, use_lz4) do
      :ok = KV.ingest_external_files!(kv, :blocks, blocks_ssts, move_files: true)
      :ok = KV.ingest_external_files!(kv, :headers, headers_ssts, move_files: true)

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

      final_ops = [
        {:put, :meta, Headers.headers_count_key(), <<p1.blocks::32>>},
        Provenance.encode_op(p1.provenance),
        {:put, :meta, "archive", :erlang.term_to_binary(meta_fields)}
      ]

      :ok = KV.write(kv, final_ops, sync: true)

      {:ok, System.monotonic_time(:millisecond) - t0}
    end
  end

  defp resolve_bip30_overwritten(_kv, _out_reader, []), do: %{}

  defp resolve_bip30_overwritten(kv, out_reader, dups) do
    # For each BIP30 duplicate occurrence `{block_id, prev_base_out, prev_n_out, new_n_out}`,
    # live outputs in `0..min(prev_n_out, new_n_out)-1` that were neither spent before
    # `block_id` nor unspendable (OP_RETURN) become `rec.overwritten`.
    Enum.reduce(dups, %{}, fn {block_id, prev_base_out, prev_n_out, new_n_out}, acc ->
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

  # --- Parallel :blocks & :headers SST emission (zero WAL / zero compaction) --

  # Matches the exact IEEE 754 quadratic block bucketing in bulk_ibd_nif.c so
  # `bm_XXX.bin` and `un_XXX.bin` cover identical contiguous block_id ranges.
  defp undo_bucket_for(block_id, total_blocks, num_undo_buckets) do
    tb = max(total_blocks, 1) * 1.0
    b = block_id * 1.0
    u = trunc(b * b / (tb * tb) * num_undo_buckets)
    min(u, num_undo_buckets - 1)
  end

  defp ensure_meta_bucket_fd!(%{meta_bucket: u, meta_fd: fd}, u) when fd != nil, do: {fd, u}

  defp ensure_meta_bucket_fd!(session, u) do
    if session.meta_fd != nil, do: :ok = :file.close(session.meta_fd)
    path = Path.join(session.dirs.block_meta, "bm_#{pad3(u)}.bin")
    {:ok, fd} = :file.open(path, [:write, :raw, :binary, {:delayed_write, 1_048_576, 500}])
    {fd, u}
  end

  defp build_blocks_ssts_parallel(dirs, undo_files, ov_map, cfg, use_lz4) do
    undo_by_u = undo_files |> Enum.with_index() |> Map.new(fn {path, u} -> {u, path} end)
    aborted = :atomics.new(1, [])

    jobs =
      for u <- (cfg.undo_buckets - 1)..0//-1,
          bm_path = Path.join(dirs.block_meta, "bm_#{pad3(u)}.bin"),
          File.exists?(bm_path) do
        {u, bm_path, Map.get(undo_by_u, u)}
      end

    worker_fun = fn {u, bm_path, un_path} ->
      if :atomics.get(aborted, 1) == 1 do
        {:error, :aborted}
      else
        sst_path = Path.join(dirs.ssts, "blocks_#{pad3(u)}.sst")

        res =
          write_block_bucket_sst(bm_path, un_path, sst_path, ov_map, use_lz4)

        case res do
          {:ok, count} ->
            File.rm(bm_path)
            if un_path, do: File.rm(un_path)
            {:ok, {u, if(count > 0, do: sst_path)}}

          {:error, _} = err ->
            :atomics.put(aborted, 1, 1)
            err
        end
      end
    end

    results =
      jobs
      |> Task.async_stream(worker_fun,
        max_concurrency: cfg.workers,
        ordered: false,
        timeout: :infinity
      )
      |> Enum.reduce({:ok, %{}}, fn
        {:ok, {:ok, {u, sst}}}, {:ok, acc} ->
          {:ok, if(sst, do: Map.put(acc, u, sst), else: acc)}

        {:ok, {:error, :aborted}}, {:error, _} = err ->
          err

        {:ok, {:error, reason}}, {:ok, _} ->
          :atomics.put(aborted, 1, 1)
          {:error, reason}

        {:exit, reason}, {:ok, _} ->
          :atomics.put(aborted, 1, 1)
          {:error, {:phase2c_blocks_worker_exit, reason}}

        _, {:error, _} = err ->
          err
      end)

    case results do
      {:ok, map} ->
        ssts = map |> Enum.sort_by(&elem(&1, 0)) |> Enum.map(&elem(&1, 1))
        {:ok, ssts}

      {:error, _} = err ->
        err
    end
  end

  defp write_block_bucket_sst(bm_path, un_path, sst_path, ov_map, use_lz4) do
    {:ok, mfd} = :file.open(bm_path, [:read, :raw, :binary, {:read_ahead, 2 * 1024 * 1024}])
    undo_cursor = undo_cursor_init(if(un_path && File.exists?(un_path), do: [un_path], else: []))

    try do
      # `:blocks` CF omits bloom filters (matching KV.cf_options(:blocks)).
      with {:ok, sst_w} <- Native.sst_writer_open(sst_path, 0, use_lz4) do
        case stream_blocks_to_sst(mfd, undo_cursor, ov_map, sst_w, [], 0, 0) do
          {:ok, 0} ->
            File.rm(sst_path)
            {:ok, 0}

          {:ok, count} ->
            with :ok <- Native.sst_writer_finish(sst_w), do: {:ok, count}

          {:error, _} = err ->
            err
        end
      end
    after
      :file.close(mfd)
      undo_cursor_close(undo_cursor)
    end
  end

  defp stream_blocks_to_sst(mfd, undo_cursor, ov_map, sst_w, batch, batch_n, total) do
    case :file.read(mfd, 4) do
      :eof ->
        if batch != [] do
          packed = batch |> Enum.reverse() |> IO.iodata_to_binary()

          case Native.sst_writer_put_batch(sst_w, packed) do
            :ok -> {:ok, total}
            {:error, _} = err -> err
          end
        else
          {:ok, total}
        end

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

        rec_bin = :erlang.term_to_binary(rec)
        entry = <<4::32, id::32, byte_size(rec_bin)::32, rec_bin::binary>>
        batch = [entry | batch]
        batch_n = batch_n + 1
        total = total + 1

        if batch_n >= @block_sst_batch do
          packed = batch |> Enum.reverse() |> IO.iodata_to_binary()

          case Native.sst_writer_put_batch(sst_w, packed) do
            :ok -> stream_blocks_to_sst(mfd, undo_cursor, ov_map, sst_w, [], 0, total)
            {:error, _} = err -> err
          end
        else
          stream_blocks_to_sst(mfd, undo_cursor, ov_map, sst_w, batch, batch_n, total)
        end
    end
  end

  defp build_headers_sst(_dirs, [], _use_lz4), do: {:ok, []}

  defp build_headers_sst(dirs, headers_ops, use_lz4) do
    sst_path = Path.join(dirs.ssts, "headers.sst")
    sorted = Enum.sort_by(headers_ops, fn {:put, :headers, k, _v} -> k end)

    # `:headers` CF uses 10-bit bloom filter (matching KV.cf_options(:headers)).
    with {:ok, sst_w} <- Native.sst_writer_open(sst_path, 1, use_lz4),
         :ok <- put_headers_chunks(sst_w, sorted),
         :ok <- Native.sst_writer_finish(sst_w) do
      {:ok, [sst_path]}
    end
  end

  defp put_headers_chunks(_sst_w, []), do: :ok

  defp put_headers_chunks(sst_w, ops) do
    {chunk, rest} = Enum.split(ops, 4_096)

    packed =
      for {:put, :headers, k, v} <- chunk,
          into: <<>>,
          do: <<byte_size(k)::32, k::binary, byte_size(v)::32, v::binary>>

    with :ok <- Native.sst_writer_put_batch(sst_w, packed) do
      put_headers_chunks(sst_w, rest)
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
