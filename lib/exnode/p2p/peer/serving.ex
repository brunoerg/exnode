defmodule Exnode.P2P.Peer.Serving do
  @moduledoc """
  Per-peer serving of `getheaders`, `getdata` (batched tx lookups + one block
  item per pass with send-buffer backpressure), `getblocktxn`, and new-tip
  block announcements (`cmpctblock`, `headers`, or `inv`).
  """

  alias Exnode.Archive
  alias Exnode.Chain.{HeaderIndex, Headers}
  alias Exnode.Chain.State, as: ChainState
  alias Exnode.Codec.{Block, Header, Tx}
  alias Exnode.P2P.{BlockServing, CompactBlock, Message, Peer, TxRelay}
  alias Exnode.P2P.Peer.Data
  alias Exnode.P2P.Peer.Data.Proto
  alias Exnode.Validation.AssumeValid

  @max_cmpctblock_depth 5
  @max_blocktxn_depth 10
  @max_blocks_to_announce 8
  @node_network_limited_min_blocks 288
  # Core STALE_RELAY_AGE_LIMIT.
  @stale_relay_age_limit_s 30 * 24 * 60 * 60
  @getdata_tx_per_pass 1_000

  @doc """
  Core `ProcessMessage` `GETHEADERS`. Answered during IBD too; an active
  chain below the minimum chain work gets an empty headers message: the peer
  would abort a sync from it, and silence would look like a stall.

  Without a locator it asks for the header of the `hash_stop` block alone, and
  gets no answer if that is not on the active chain. (Core also gives the
  header of a recent stale block; as with getdata, exnode does not.)
  """
  def serve_getheaders(%Data{} = data, %{locator: loc, hash_stop: stop}) do
    if length(loc) > Message.max_locator_sz() do
      {:stop, {:shutdown, :locator_too_large}, data}
    else
      idx = Headers.index(data.node.headers)
      tip = active_tip_entry(data, idx)

      headers =
        cond do
          tip.chain_work < data.p.minimum_chain_work -> []
          loc == [] -> active_header(idx, tip, stop)
          true -> active_headers_after(idx, tip, loc, stop)
        end

      {:ok, if(headers, do: Peer.push(data, {:headers, headers}), else: data)}
    end
  end

  @doc "Core `ProcessGetData`: serves leading tx items, then at most one block item."
  def process_getdata(%Data{proto: %Proto{} = proto} = data) do
    {tx_items, q} = take_tx_items(proto.getdata_queue, [], 0)
    data = serve_txs(%{data | proto: %{proto | getdata_queue: q}}, tx_items)

    result =
      if Peer.paused?(data) do
        {:ok, data}
      else
        case :queue.out(data.proto.getdata_queue) do
          {{:value, %{type: t} = item}, q} when t in [:block, :cmpct_block] ->
            serve_block(Data.update_proto(data, &%{&1 | getdata_queue: q}), item)

          {{:value, %{type: t}}, q} when t not in [:tx, :wtx, :block, :cmpct_block] ->
            {:ok, Data.update_proto(data, &%{&1 | getdata_queue: q})}

          _ ->
            {:ok, data}
        end
      end

    case result do
      {:ok, data} ->
        if Peer.getdata_pending?(data) and not Peer.paused?(data),
          do: send(self(), :continue_getdata)

        {:ok, data}

      stop ->
        stop
    end
  end

  @doc "Core `ProcessGetBlockTxn`."
  def serve_getblocktxn(%Data{} = data, payload) do
    case CompactBlock.decode_getblocktxn(payload) do
      {:error, why} ->
        Peer.dropped(data, "getblocktxn", why)

      {:ok, _hash, []} ->
        {:stop, {:shutdown, :empty_getblocktxn}, data}

      {:ok, hash, indexes} ->
        tip_h = ChainState.view_tip(ChainState.view(data.node.chain_state)).height

        case servable_block(data, hash) do
          :notfound ->
            {:ok, data}

          {:ok, h, raw} when tip_h - h >= @max_blocktxn_depth ->
            {:ok, Peer.push(data, {:block, raw})}

          {:ok, _h, raw} ->
            {:ok, ranges} = Block.tx_ranges(raw)

            if List.last(indexes) >= tuple_size(ranges) do
              Peer.misbehaving(data, "getblocktxn with out-of-bounds tx indices")
            else
              txs = select_txs(raw, ranges, indexes)
              {:ok, Peer.push(data, {:blocktxn, CompactBlock.encode_blocktxn_raw(hash, txs)})}
            end
        end
    end
  end

  @doc "Slices serialized transactions at `indexes` from `raw` using `ranges`."
  def select_txs(raw, ranges, indexes) do
    Enum.map(indexes, fn i ->
      {offset, len} = elem(ranges, i)
      binary_part(raw, offset, len)
    end)
  end

  @doc """
  The tip peers are told about: the committed one. getdata reads the committed
  archive, and a peer told of a block it then cannot get (notfound) does not
  ask again. The active tip is ahead of it until its commit is on disk.
  """
  def served_tip(view), do: view |> ChainState.view_reader() |> Archive.tip()

  @doc "Core `SendMessages` block announcements."
  def maybe_announce_blocks(%Data{proto: %Proto{} = proto} = data) do
    view = data.node[:chain_state] && ChainState.view(data.node.chain_state)
    tip = view && served_tip(view)

    cond do
      tip == nil or tip.hash == proto.announced ->
        data

      proto.announced == nil ->
        Data.update_proto(data, &%{&1 | announced: tip.hash})

      Peer.initial_block_download?(data) ->
        Data.update_proto(data, &%{&1 | announced: tip.hash})

      true ->
        announce_new_blocks(data, tip)
    end
  end

  # --- internal helpers -------------------------------------------------------

  defp on_active?(idx, tip, e),
    do: e.height <= tip.height and HeaderIndex.ancestor(idx, tip, e.height).hash == e.hash

  # `[header]` of the block `hash` of the active chain, or nil.
  defp active_header(idx, tip, hash) do
    e = HeaderIndex.lookup(idx, hash)
    if e && on_active?(idx, tip, e), do: [decode_header(e.raw)]
  end

  # The active chain's headers after the locator's fork point, up to `stop`
  # or the message limit.
  defp active_headers_after(idx, tip, loc, stop) do
    fork =
      Enum.find_value(loc, fn h ->
        e = HeaderIndex.lookup(idx, h)
        e && on_active?(idx, tip, e) && e
      end) || HeaderIndex.ancestor(idx, tip, 0)

    last = min(tip.height, fork.height + Message.max_headers_results())

    if last <= fork.height do
      []
    else
      idx
      |> path_down(HeaderIndex.ancestor(idx, tip, last), fork.height, [])
      |> Enum.reduce_while([], fn e, acc ->
        acc = [decode_header(e.raw) | acc]
        if e.hash == stop, do: {:halt, acc}, else: {:cont, acc}
      end)
      |> Enum.reverse()
    end
  end

  # The entries above height `floor` up to `e`, lowest first, by parent
  # links. Off the best-header chain (the active tip on a fork that is not
  # the best header) each `HeaderIndex.ancestor/3` walks parent links from
  # the tip, so one call per header made getheaders quadratic.
  defp path_down(_idx, %{height: h}, floor, acc) when h <= floor, do: acc

  defp path_down(idx, e, floor, acc),
    do: path_down(idx, HeaderIndex.prev(idx, e), floor, [e | acc])

  defp active_tip_entry(data, idx) do
    tip = served_tip(ChainState.view(data.node.chain_state))
    HeaderIndex.lookup(idx, tip.hash)
  end

  # A block a peer may have: one of the active chain or, for a while, one that
  # was (Core BlockRequestAllowed). The peer may ask for blocks of the branch it
  # was told of after a reorg here, and asks nobody else while it waits.
  defp block_ref(data, hash) do
    reader = ChainState.view_reader(ChainState.view(data.node.chain_state))
    idx = Headers.index(data.node.headers)

    with id when id != nil <- Archive.block_id(reader, hash),
         e when e != nil <- HeaderIndex.lookup(idx, hash),
         true <- Archive.on_chain?(reader, id) or recent_stale?(idx, e, data.p),
         true <- not Archive.witness_pruned?(reader, id) do
      {:ok, reader, id, e.height}
    else
      _ -> :notfound
    end
  end

  # Archived, so once connected and valid, unless it was invalidated since.
  defp recent_stale?(idx, e, p) do
    best = HeaderIndex.best(idx)

    e.status != :failed and best.time - e.time < @stale_relay_age_limit_s and
      AssumeValid.proof_equivalent_time(best, e, best, p) < @stale_relay_age_limit_s
  end

  defp servable_block(data, hash) do
    with {:ok, reader, id, height} <- block_ref(data, hash),
         {:ok, {:block, raw}} <-
           cached_block(data, reader, id, hash, :witness, near_tip?(data, height)) do
      {:ok, height, raw}
    else
      _ -> :notfound
    end
  end

  defp cached_block(data, reader, id, hash, format, priority) do
    BlockServing.get(
      data.node[:block_serving],
      reader,
      id,
      hash,
      format,
      Map.get(data.node, :decode_block, &Block.decode_exact/1),
      priority
    )
  end

  defp near_tip?(data, height),
    do:
      ChainState.view_tip(ChainState.view(data.node.chain_state)).height - height <
        @max_blocktxn_depth

  defp take_tx_items(q, acc, n) when n >= @getdata_tx_per_pass, do: {Enum.reverse(acc), q}

  defp take_tx_items(q, acc, n) do
    case :queue.peek(q) do
      {:value, %{type: t} = item} when t in [:tx, :wtx] ->
        take_tx_items(:queue.drop(q), [item | acc], n + 1)

      _ ->
        {Enum.reverse(acc), q}
    end
  end

  defp serve_txs(data, []), do: data

  defp serve_txs(data, tx_items) do
    if data.node[:tx_relay] != nil and data.conn_type != :block_relay and
         data.handshake.version.relay do
      {txs, missing} = TxRelay.lookup(data.node.tx_relay, tx_items)
      {data, rest, notfound} = push_txs(data, tx_items, txs, MapSet.new(missing), [])
      data = if notfound != [], do: Peer.push(data, {:notfound, notfound}), else: data

      Data.update_proto(data, fn proto ->
        %{proto | getdata_queue: :queue.join(:queue.from_list(rest), proto.getdata_queue)}
      end)
    else
      data
    end
  end

  defp push_txs(data, [], _txs, _missing, nf), do: {data, [], Enum.reverse(nf)}

  defp push_txs(data, [i | rest] = items, txs, missing, nf) do
    if Peer.paused?(data) do
      {data, items, Enum.reverse(nf)}
    else
      if MapSet.member?(missing, i) do
        push_txs(data, rest, txs, missing, [i | nf])
      else
        [tx | txs] = txs
        push_txs(Peer.push(data, {:tx, tx_bytes(tx, i)}), rest, txs, missing, nf)
      end
    end
  end

  defp tx_bytes(tx, %{type: :tx, witness: false}),
    do: IO.iodata_to_binary(Tx.encode(tx, witness: false))

  defp tx_bytes(tx, _item), do: tx.raw

  defp serve_block(data, item) do
    tip_h = ChainState.view_tip(ChainState.view(data.node.chain_state)).height
    limited = Bitwise.band(data.node.services, Message.service(:network)) == 0

    case block_ref(data, item.hash) do
      :notfound ->
        {:ok, Peer.push(data, {:notfound, [item]})}

      {:ok, _, _, h} when limited and tip_h - h > @node_network_limited_min_blocks + 2 ->
        {:stop, {:shutdown, :request_below_network_limited_threshold}, data}

      {:ok, reader, id, h} ->
        format =
          cond do
            item.type == :cmpct_block and tip_h - h < @max_cmpctblock_depth -> :compact
            item.type == :cmpct_block or item.witness -> :witness
            true -> :stripped
          end

        case cached_block(data, reader, id, item.hash, format, tip_h - h < @max_blocktxn_depth) do
          {:ok, msg} -> {:ok, Peer.push(data, msg)}
          :notfound -> {:ok, Peer.push(data, {:notfound, [item]})}
        end
    end
  end

  defp announce_new_blocks(%Data{proto: %Proto{} = proto} = data, tip) do
    idx = Headers.index(data.node.headers)
    tip_e = HeaderIndex.lookup(idx, tip.hash)
    prev = HeaderIndex.lookup(idx, proto.announced)

    known =
      [proto.best_known, prev]
      |> Enum.filter(
        &(&1 != nil and &1.height <= tip_e.height and
            HeaderIndex.ancestor(idx, tip_e, &1.height).hash == &1.hash)
      )
      |> Enum.max_by(& &1.height, fn -> nil end)

    new =
      case known do
        nil -> nil
        k when k.height >= tip_e.height -> []
        k -> for h <- (k.height + 1)..tip_e.height, do: HeaderIndex.ancestor(idx, tip_e, h)
      end

    data = Data.update_proto(data, &%{&1 | announced: tip.hash})

    cond do
      new == [] ->
        data

      proto.hb_requested and new != nil and length(new) == 1 ->
        with {:ok, reader, id, _} <- block_ref(data, tip.hash),
             {:ok, msg} <- cached_block(data, reader, id, tip.hash, :compact, true) do
          Peer.push(data, msg)
        else
          _ -> Peer.push(data, {:inv, [%{type: :block, hash: tip.hash}]})
        end

      proto.prefers_headers and new != nil and length(new) <= @max_blocks_to_announce ->
        Peer.push(data, {:headers, Enum.map(new, &decode_header(&1.raw))})

      true ->
        Peer.push(data, {:inv, [%{type: :block, hash: tip.hash}]})
    end
  end

  defp decode_header(raw) do
    {h, ""} = Header.decode(raw)
    h
  end
end
