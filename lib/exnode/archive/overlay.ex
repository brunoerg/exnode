defmodule Exnode.Archive.Overlay do
  @moduledoc """
  In-memory coin view in front of the archive. Mirrors the role of Core v32.1
  `CCoinsViewCache` (coins.cpp) over `CCoinsViewDB`, adapted to the archive
  (which needs no UTXO database).

  Two kinds of entry:
  * **coins**: `{txid, vout} => {gen, coin}`, outputs created by connected
    blocks and still unspent on the selected chain. `gen` is the archive id of
    the creating block. Entries of uncommitted blocks (gen > `flushed`) are
    the overlay that lets blocks connect ahead of the durable commit.
    Entries of committed blocks stay as a cache until evicted (oldest first)
    while the cache is over its byte budget `max` (see `memory/1`).
  * **spent**: outpoints spent by connected but uncommitted blocks. The
    archive's `spends` records for them are not written yet, so this set masks
    them. It is cleared when the batch commits.

  Invariant: a coin entry is an unspent output on the selected chain, so a hit
  answers `resolve` without the archive. Any disconnect clears everything
  (reorgs are rare; Core's cache is likewise rebuilt from the DB).

  The tables live in native memory (`native/overlay_nif`), sharded across 32
  open-addressing tables with 8-byte slots, fixed-size slab pools for standard
  32-byte txid outputs (zero malloc header overhead for >99% of mainnet UTXOs),
  and an intrusive doubly-linked FIFO list across live coins so spending a coin
  reclaims all of its memory immediately with zero dead-outpoint retention.
  The archive's process is the only writer; other processes (prefetch) may
  test membership with `answerable?/2`. The memory is freed when the last
  reference to the tables goes (or by `close/1`).
  """

  defstruct [:tab, flushed: -1, max: 0]

  @on_load :load_nif

  @doc false
  def load_nif do
    path = :filename.join(:code.priv_dir(:exnode), ~c"native/overlay_nif")
    :erlang.load_nif(path, 0)
  end

  @doc "`max_bytes`: cache budget (Core `-dbcache` role). 0 keeps only uncommitted entries."
  def new(max_bytes), do: %__MODULE__{tab: new_nif(), max: max_bytes}

  @doc "Memory charged against the budget, in bytes: the native tables (slots and live entries)."
  def memory(%__MODULE__{} = ov), do: native_bytes(ov)

  @doc "Bytes held by the native tables (slots and entries, both kinds)."
  def native_bytes(%__MODULE__{tab: t}), do: elem(info_nif(t), 2)

  @doc "`{:ok, coin}`, `:spent` (by an uncommitted block) or `:unknown`."
  def lookup(%__MODULE__{tab: t}, {txid, vout}), do: lookup_nif(t, txid, vout)

  @doc """
  Non-blocking `lookup/2` for non-owner processes on normal BEAM schedulers
  (e.g. lock-free `Chain.View` reads): returns `{:ok, coin}`, `:spent`,
  `:unknown`, or `:busy` if the owner holds the shard write lock on a dirty
  CPU scheduler.
  """
  def try_lookup(%__MODULE__{tab: t}, {txid, vout}), do: try_lookup_nif(t, txid, vout)

  @doc """
  The overlay's tables alone, for another process to test outpoints with
  `answerable?/2` (prefetch). The tables stay written by the archive's
  process only.
  """
  def hint(%__MODULE__{tab: t}), do: %__MODULE__{tab: t}

  @doc """
  True if `lookup/2` answers `op` right now (a coin, or a spend by an
  uncommitted block). From another process this is advisory only: the owner
  may evict or clear entries at any moment, and while the owner is writing
  the target shard this answers false without waiting (the caller then
  resolves `op` itself).
  """
  def answerable?(%__MODULE__{tab: t}, {txid, vout}), do: member_nif(t, txid, vout)

  @doc """
  Batched counterpart to `answerable?/2`: returns the subset of `ops`
  (`[{txid, vout}]`) that the overlay does not currently answer with full coins,
  grouping by shard so each non-empty shard's read lock is tried at most once.
  """
  def filter_unknown(%__MODULE__{tab: t}, ops), do: filter_unknown_nif(t, ops)

  @doc """
  Milestone counterpart to `filter_unknown/2`: returns the subset of `ops` not
  answered by either full coins, compact ID-only entries, or uncommitted spends.
  """
  def filter_unknown_ids(%__MODULE__{tab: t}, ops), do: filter_unknown_ids_nif(t, ops)

  @doc """
  Batched counterpart to `lookup/2` for the archive owner: returns
  `{coins_map, spent_ops, unknown_ops}` where `coins_map` maps found outpoints
  to `{:ok, coin}`. Compact ID-only entries are treated as unknown so `:full`
  validation transparently falls back to committed output reads.
  """
  def lookup_many(%__MODULE__{tab: t}, ops), do: lookup_many_nif(t, ops)

  @doc """
  Milestone ID-only batched lookup for the archive owner: accepts raw (un-deduped)
  `ops` and returns `{ids_map, spent_ops, unknown_ops}` where `ids_map` maps found
  outpoints directly to `output_id` (uint64) across both full and ID-only entries.
  """
  def lookup_ids_many(%__MODULE__{tab: t}, ops), do: lookup_ids_many_nif(t, ops)

  @doc """
  Applies a connected block: `spent` outpoints are removed and masked, then
  `created` (`%{op => coin}`, unspendable outputs already excluded) is added.
  The tables keep their own copies of keys and scripts, never a reference
  into a block binary.
  """
  def apply_block(%__MODULE__{} = ov, gen, created, spent),
    do: apply_prepared(ov, prepare_block(gen, created, spent))

  @doc """
  Milestone ID-only counterpart to `apply_block/4`: `created` maps
  `op => output_id` (or `%{output_id: id}`), storing compact 56-byte entries
  without value, height, coinbase, or script_pubkey.
  """
  def apply_block_ids(%__MODULE__{} = ov, gen, created, spent),
    do: apply_prepared(ov, prepare_block_ids(gen, created, spent))

  @doc """
  The table-independent part of `apply_block/4`: the block's spent
  outpoints and created coins packed into binaries. Pure, so any process may
  build it (the archive's preparation workers do); `apply_prepared/2` applies it.
  """
  def prepare_block(gen, created, spent) do
    {coins, n} =
      Enum.reduce(created, {[], 0}, fn {op, c}, {cs, cnt} ->
        spk = c.script_pubkey

        rec = [
          op_rec(op),
          <<c.output_id::64, c.value::64, c.height::32, if(c.coinbase, do: 1, else: 0)::8,
            byte_size(spk)::32>>,
          spk
        ]

        {[rec | cs], cnt + 1}
      end)

    %{
      gen: gen,
      id_only: false,
      mask: pack_ops(spent),
      coins: IO.iodata_to_binary(coins),
      n: n
    }
  end

  @doc """
  Pure packing counterpart to `apply_block_ids/4` for milestone blocks:
  `created` entries are `{op, output_id}` (or `{op, %{output_id: id}}`).
  """
  def prepare_block_ids(gen, created, spent) do
    {coins, n} =
      Enum.reduce(created, {[], 0}, fn
        {op, id}, {cs, cnt} when is_integer(id) ->
          {[op_rec(op), <<id::64>> | cs], cnt + 1}

        {op, %{output_id: id}}, {cs, cnt} ->
          {[op_rec(op), <<id::64>> | cs], cnt + 1}

        {_op, :spent}, acc ->
          acc
      end)

    %{
      gen: gen,
      id_only: true,
      mask: pack_ops(spent),
      coins: IO.iodata_to_binary(coins),
      n: n
    }
  end

  @doc "Applies a `prepare_block/3` or `prepare_block_ids/3` result."
  def apply_prepared(%__MODULE__{tab: t} = ov, %{
        gen: gen,
        id_only: true,
        mask: mask,
        coins: coins,
        n: n
      }) do
    {:ok, spent_us, created_us, spent_n} = apply_ids_nif(t, gen, mask, coins)
    bump(:ov_spent_us, spent_us)
    bump(:ov_created_us, created_us)
    bump(:ov_spent_n, spent_n)
    bump(:ov_created_n, n)
    ov
  end

  def apply_prepared(%__MODULE__{tab: t} = ov, %{
        gen: gen,
        mask: mask,
        coins: coins,
        n: n
      }) do
    # One call, so a malformed block changes nothing; it times its two
    # phases itself. Out of memory it raises :enomem with the block partly
    # applied: the owner must not go on with these tables (the chain state
    # treats it as fatal and restarts from its last commit).
    {:ok, spent_us, created_us, spent_n} = apply_nif(t, gen, mask, coins)
    bump(:ov_spent_us, spent_us)
    bump(:ov_created_us, created_us)
    bump(:ov_spent_n, spent_n)
    bump(:ov_created_n, n)
    ov
  end

  # <<txid size, txid, vout::32>> per outpoint (a 32-byte txid on mainnet).
  defp pack_ops(ops), do: IO.iodata_to_binary(Enum.map(ops, &op_rec/1))
  defp op_rec({txid, vout}), do: [byte_size(txid), txid, <<vout::32>>]

  @doc """
  The batch up to `gen` is committed: spend records are on disk, entries
  become evictable. `gen` never decreases (the archive passes its highest
  block id, `next.block - 1`; reconnected blocks keep lower ids), so a
  generation once committed stays committed; eviction without a cache budget
  relies on this.
  """
  def committed(%__MODULE__{tab: t, max: max} = ov, gen) do
    t0 = System.monotonic_time(:microsecond)
    :ok = clear_nif(t, :spent)
    t1 = System.monotonic_time(:microsecond)
    {evicted, all?} = evict_to_budget_nif(t, gen, max)
    bump(:ov_mask_clear_us, t1 - t0)
    bump(:ov_evict_us, System.monotonic_time(:microsecond) - t1)
    bump(:ov_evicted, evicted)
    if all?, do: bump(:ov_evict_all, 1)
    %{ov | flushed: gen}
  end

  @doc """
  Pipelined counterpart to `committed/2`: clears only uncommitted spent masks
  with `gen <= gen` (preserving newer batch N+1 spent masks) and evicts
  committed coins `<= gen` to budget.
  """
  def committed_upto(%__MODULE__{tab: t, max: max} = ov, gen) do
    t0 = System.monotonic_time(:microsecond)
    :ok = clear_spent_upto_nif(t, gen)
    t1 = System.monotonic_time(:microsecond)
    {evicted, all?} = evict_to_budget_nif(t, gen, max)
    bump(:ov_mask_clear_us, t1 - t0)
    bump(:ov_evict_us, System.monotonic_time(:microsecond) - t1)
    bump(:ov_evicted, evicted)
    if all?, do: bump(:ov_evict_all, 1)
    %{ov | flushed: gen}
  end

  @doc "Drops everything (disconnect)."
  def clear(%__MODULE__{tab: t} = ov) do
    :ok = clear_nif(t, :all)
    ov
  end

  @doc "Coin entries held."
  def size(%__MODULE__{tab: t}), do: elem(info_nif(t), 0)

  @doc "Masked (spent, uncommitted) outpoints held."
  def spent_size(%__MODULE__{tab: t}), do: elem(info_nif(t), 1)

  @doc false
  # The generation a coin entry belongs to, or nil (tests).
  def gen_of(%__MODULE__{tab: t}, {txid, vout}), do: gen_of_nif(t, txid, vout)

  @doc false
  # Drops the coin entries of `ops` as an eviction would (tests: a cache
  # entry gone between preparation and use).
  def drop(%__MODULE__{tab: t}, ops) do
    _ = drop_nif(t, pack_ops(ops))
    :ok
  end

  @doc "Frees the tables now (they are freed anyway once unreferenced)."
  def close(%__MODULE__{tab: t}), do: :ok = clear_nif(t, :all)

  defp new_nif, do: :erlang.nif_error(:nif_not_loaded)
  defp apply_nif(_t, _gen, _mask, _coins), do: :erlang.nif_error(:nif_not_loaded)
  defp apply_ids_nif(_t, _gen, _mask, _coins), do: :erlang.nif_error(:nif_not_loaded)
  defp lookup_nif(_t, _txid, _vout), do: :erlang.nif_error(:nif_not_loaded)
  defp try_lookup_nif(_t, _txid, _vout), do: :erlang.nif_error(:nif_not_loaded)
  defp member_nif(_t, _txid, _vout), do: :erlang.nif_error(:nif_not_loaded)
  defp filter_unknown_nif(_t, _ops), do: :erlang.nif_error(:nif_not_loaded)
  defp filter_unknown_ids_nif(_t, _ops), do: :erlang.nif_error(:nif_not_loaded)
  defp lookup_many_nif(_t, _ops), do: :erlang.nif_error(:nif_not_loaded)
  defp lookup_ids_many_nif(_t, _ops), do: :erlang.nif_error(:nif_not_loaded)
  defp gen_of_nif(_t, _txid, _vout), do: :erlang.nif_error(:nif_not_loaded)
  defp evict_to_budget_nif(_t, _flushed, _max), do: :erlang.nif_error(:nif_not_loaded)
  defp drop_nif(_t, _ops), do: :erlang.nif_error(:nif_not_loaded)
  defp clear_spent_upto_nif(_t, _gen), do: :erlang.nif_error(:nif_not_loaded)
  defp clear_nif(_t, _which), do: :erlang.nif_error(:nif_not_loaded)
  defp info_nif(_t), do: :erlang.nif_error(:nif_not_loaded)

  @doc """
  Takes (and resets) this process's overlay work counters (per block or
  per commit, never per entry): `ov_spent_us`/`ov_spent_n` (spent outpoints
  removed and masked), `ov_created_us`/`ov_created_n` (created coins copied
  and inserted), `ov_mask_clear_us` (commit: spent mask cleared),
  `ov_evict_us`/`ov_evicted` (commit: committed live coins evicted;
  `ov_evict_all`: whole-table evictions without a cache budget).
  """
  def take_stats do
    Map.new(
      [
        :ov_spent_us,
        :ov_spent_n,
        :ov_created_us,
        :ov_created_n,
        :ov_mask_clear_us,
        :ov_evict_us,
        :ov_evicted,
        :ov_evict_all
      ],
      &{&1, Process.delete({__MODULE__, &1}) || 0}
    )
  end

  defp bump(k, n), do: Process.put({__MODULE__, k}, (Process.get({__MODULE__, k}) || 0) + n)
end
