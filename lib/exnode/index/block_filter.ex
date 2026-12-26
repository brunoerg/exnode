defmodule Exnode.Index.BlockFilter do
  @moduledoc """
  BIP157/158 basic filter index (Core v32.1 `index/blockfilterindex.cpp`).
  For each block on the active chain, the filter and its filter header are
  stored by block hash (`<<"f", hash>>` -> `<<header::32-bytes, filter>>`),
  so blocks that a reorg disconnects keep theirs, as Core's index does. The
  `Exnode.Index.Follower` keeps it in step with the committed chain.

  Next to each filter, `<<"s", hash>>` -> `<<filter_hash::32-bytes,
  header::32-bytes>>` (Core's DBVal keeps hash and header apart from the
  filter): getcfheaders / getcfcheckpt read only these 64 bytes, never whole
  filters. An index built before this record existed is
  backfilled in the background (cursor `"sfill"`); until then a missing
  record falls back to the filter.

  Reads run in the caller's process (RocksDB is safe for concurrent
  readers), not in this server, which only builds the index.
  """
  use GenServer

  alias Exnode.{Archive, BlockFilter, Clock, StorageError}
  alias Exnode.Index.{Follower, Server}
  alias Exnode.Node.Runtime
  alias Exnode.Store.KV

  @cf :filters
  @tick_ms 200
  # Blocks backfilled per tick (see moduledoc).
  @backfill_batch 2_000

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))

  @doc "`{:ok, filter, header}`, or `:not_found`."
  def get(server, hash), do: lookup(kv(server), hash)

  @doc "One ordered multi_get for a BIP157 request, including missing entries: `{:ok, filter, header} | :not_found`."
  def get_many(_server, []), do: []

  def get_many(server, hashes),
    do: KV.multi_get(kv(server), @cf, Enum.map(hashes, &("f" <> &1))) |> Enum.map(&decode/1)

  @doc """
  `{:ok, filter_hash, header} | :not_found` per hash, in order, without
  reading the filters (except for blocks not yet backfilled).
  """
  def get_headers(_server, []), do: []

  def get_headers(server, hashes) do
    kv = kv(server)
    found = KV.multi_get(kv, @cf, Enum.map(hashes, &("s" <> &1)))

    case for({h, :not_found} <- Enum.zip(hashes, found), do: h) do
      [] ->
        Enum.map(found, &decode_summary/1)

      missing ->
        fallback = Map.new(Enum.zip(missing, get_many(server, missing)))

        for {h, r} <- Enum.zip(hashes, found) do
          case {r, fallback[h]} do
            {{:ok, _} = ok, _} -> decode_summary(ok)
            {:not_found, {:ok, f, header}} -> {:ok, Exnode.BlockFilter.filter_hash(f), header}
            {:not_found, _} -> :not_found
          end
        end
    end
  end

  defp kv(server), do: Server.kv(__MODULE__, server)

  @doc "Indexed tip `{height, hash}`."
  def tip(server), do: GenServer.call(server, :tip)

  @doc "Waits until the index reaches `hash` (tests, RPC)."
  def sync_to(server, hash, timeout \\ 30_000),
    do: GenServer.call(server, {:sync_to, hash}, timeout)

  @impl true
  def init(opts) do
    st = Server.init_store(__MODULE__, opts, &Runtime.filters_kv/1)
    send(self(), :tick)
    {:ok, st}
  end

  @impl true
  def handle_call(:kv, _from, st), do: {:reply, st.kv, st}
  def handle_call(:tip, _from, st), do: {:reply, Follower.tip(st.kv, @cf), st}

  def handle_call({:sync_to, hash}, from, st) do
    if lookup(st.kv, hash) != :not_found,
      do: {:reply, :ok, st},
      else: {:noreply, %{st | waiters: [{hash, from} | st.waiters]}}
  end

  @impl true
  def handle_info(:tick, st) do
    {result, st} = pass(st)
    Server.schedule_next(st, result, @tick_ms)
    {:noreply, st}
  end

  def handle_info({Clock, :tick, from, ref}, st) do
    st = Server.run_all(st, &pass/1)
    Clock.ticked({from, ref})
    {:noreply, st}
  end

  def handle_info({:EXIT, _pid, reason}, st), do: Server.handle_exit(reason, st)

  # Indexes up to the chain state's tip, or one batch of it (`:more`).
  defp pass(st) do
    tip_before = Follower.tip(st.kv, @cf)

    result =
      Server.run_tick("filter index", st.chain_state, :done, fn ->
        Follower.sync(st.kv, @cf, st.chain_state, &connect(st.kv, &1, &2, &3), fn _, _, _ ->
          []
        end)
      end)

    for {{:filter_header, _} = k, _} <- Process.get(), do: Process.delete(k)
    bf_status = backfill(st.kv)
    backfilled? = bf_status != :ok
    wrote? = backfilled? or Follower.tip(st.kv, @cf) != tip_before
    caught_up? = result == :done and bf_status != :more

    st =
      Server.maybe_snapshot(
        %{st | dirty_since_snap: st.dirty_since_snap or wrote?},
        @cf,
        caught_up?
      )

    waiters =
      Enum.reject(st.waiters, fn {h, from} ->
        lookup(st.kv, h) != :not_found and GenServer.reply(from, :ok) == :ok
      end)

    {result, %{st | waiters: waiters}}
  end

  @impl true
  def terminate(reason, st), do: Server.terminate_store("filter index", @cf, reason, st)

  defp lookup(kv, hash) do
    decode(KV.get(kv, @cf, "f" <> hash))
  end

  defp decode({:ok, <<header::binary-size(32), filter::binary>>}), do: {:ok, filter, header}
  defp decode(:not_found), do: :not_found

  defp decode_summary({:ok, <<fh::binary-size(32), header::binary-size(32)>>}),
    do: {:ok, fh, header}

  # Writes the missing summary records of an index built before they existed,
  # @backfill_batch heights per tick, from the cursor up to the indexed tip.
  # Returns `:ok` (already done), `:more` (wrote batch, more remains), or `:done_wrote`.
  defp backfill(kv) do
    case KV.get(kv, @cf, "sfill") do
      {:ok, "done"} ->
        :ok

      cursor ->
        from = with {:ok, <<h::32>>} <- cursor, do: h, else: (_ -> 0)
        {tip, _} = Follower.tip(kv, @cf)
        to = min(tip, from + @backfill_batch - 1)

        hashes = for h <- from..to//1, hash = Follower.hash_at(kv, @cf, h), hash != nil, do: hash
        have = KV.multi_get(kv, @cf, Enum.map(hashes, &("s" <> &1)))

        ops =
          for {hash, :not_found} <- Enum.zip(hashes, have),
              {:ok, f, header} <- [lookup(kv, hash)],
              do: {:put, @cf, "s" <> hash, Exnode.BlockFilter.filter_hash(f) <> header}

        done? = to >= tip
        next = if done?, do: "done", else: <<to + 1::32>>
        :ok = KV.write(kv, ops ++ [{:put, @cf, "sfill", next}], sync: false)
        if done?, do: :done_wrote, else: :more
    end
  end

  # Builds the block's filter; its header chains on the parent's.
  defp connect(kv, height, id, reader) do
    rec = Archive.block_record!(reader, id)
    {outs, spent} = Archive.block_scripts(reader, id)
    filter = BlockFilter.build(rec.hash, outs, spent)

    prev_header =
      if height == 0 do
        <<0::256>>
      else
        prev_hash = Archive.block_record!(reader, rec.prev_id).hash

        case lookup(kv, prev_hash) do
          {:ok, _, h} ->
            h

          :not_found ->
            Process.get({:filter_header, prev_hash}) ||
              StorageError.raise_and_latch!(
                kv.guard,
                :filters,
                {:missing_parent_filter, height, prev_hash},
                "filter of parent at height #{height - 1} not indexed"
              )
        end
      end

    header = BlockFilter.header(filter, prev_header)
    # Within one batch the parent's header is not in the KV yet.
    Process.put({:filter_header, rec.hash}, header)

    [
      {:put, @cf, "f" <> rec.hash, header <> filter},
      {:put, @cf, "s" <> rec.hash, BlockFilter.filter_hash(filter) <> header}
    ]
  end
end
