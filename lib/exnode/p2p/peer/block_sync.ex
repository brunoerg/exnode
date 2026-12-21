defmodule Exnode.P2P.Peer.BlockSync do
  @moduledoc """
  Per-peer block download requests, block reception (`ProcessBlock`), BIP152
  compact block / `blocktxn` reconstruction, partial reconstruction timeouts,
  and block invalidation punishment (`MaybePunishNodeForBlock`).
  """

  import Bitwise
  require Logger

  alias Exnode.Archive
  alias Exnode.Chain.{HeaderIndex, Headers, Outcome}
  alias Exnode.Chain.State, as: ChainState
  alias Exnode.Codec.Block
  alias Exnode.Consensus.Pow
  alias Exnode.Crypto.Hash
  alias Exnode.Mempool
  alias Exnode.P2P.{BlockDownload, CompactBlock, DecodeBudget, HighBandwidth, Message, Peer}
  alias Exnode.P2P.Peer.{Data, HeadersHandler}
  alias Exnode.P2P.Peer.Data.Proto
  alias Exnode.Validation.Block, as: BlockRules
  alias Exnode.Validation.Policy

  @max_partials 16
  @max_cmpct_seen 16
  @max_rebuilt_deferred 256
  @partial_timeout_s 60

  @doc "Core `SendMessages` block download request pass."
  def maybe_request_blocks(%Data{node: %{block_download: bd}, proto: %Proto{} = proto} = data)
      when bd != nil do
    v = data.handshake.version
    serves = v != nil and (v.services &&& Message.service(:network)) != 0

    if serves do
      best = proto.best_known && proto.best_known.hash
      # (IBD matters only for a non-preferred peer; skip the lookup otherwise.)
      opts = [
        preferred: not data.inbound,
        ibd: data.inbound and Peer.initial_block_download?(data)
      ]

      case BlockDownload.request(bd, self(), best, opts) do
        [] ->
          data

        hashes ->
          items = block_getdata_items(data.node[:headers], data.node[:chain_state], hashes)
          Peer.push(data, {:getdata, items})
      end
    else
      data
    end
  end

  def maybe_request_blocks(data), do: data

  @doc """
  Core `ProcessMessage` `BLOCK`: decodes `payload`, checks mutation against
  known parent, runs `CheckBlock`, and submits to `ChainState`.

  When `decode_sup` is configured on `data.node`, block decoding, mutation
  checks, `CheckBlock`, and submission run inside a short-lived supervised
  worker so the peer process never allocates a 25–45 MB decoded `%Block{}` on
  its own heap; BEAM reclaims the worker heap in O(1) on exit.
  """
  def received_block_payload(%Data{} = data, payload) do
    peer = self()
    ibd = Peer.initial_block_download?(data)
    headers_name = data.node.headers
    params = data.p
    bd = data.node[:block_download]
    cs = data.node[:chain_state]
    script_engine = data.node[:script_engine] || Exnode.ScriptEngine.default()

    work = fn ->
      case Block.decode_exact(payload) do
        {:error, _} ->
          :decode_error

        {:ok, %Block{} = b} ->
          idx = Headers.index(headers_name)
          prev = HeaderIndex.lookup(idx, b.header.prev_hash)
          policy = cs && ChainState.view_policy(ChainState.view(cs))

          mutated? =
            case prev do
              nil ->
                false

              prev ->
                entry = HeaderIndex.lookup(idx, b.header.hash)

                skip_wit? =
                  policy != nil and entry != nil and
                    Policy.skip_witness?(policy, idx, entry) and
                    not Enum.any?(b.txs, & &1.has_witness)

                CompactBlock.mutated?(
                  b,
                  if(skip_wit?, do: :skip_witness, else: prev.height + 1 >= params.segwit_height)
                )
            end

          if mutated? do
            {:mutated, b.header.hash}
          else
            in_flight =
              bd != nil and
                BlockDownload.received(bd, peer, b.header.hash, byte_size(b.raw))

            outcome =
              submit_decoded_block(cs, b, params, ibd, in_flight, peer, idx, prev, script_engine)

            if bd != nil,
              do:
                BlockDownload.checked(
                  bd,
                  peer,
                  b.header.hash,
                  outcome in [nil, {:ok, :connected}, {:ok, :stored}, {:ok, :duplicate}]
                )

            {:processed, b.header.hash, outcome}
          end
      end
    end

    case DecodeBudget.with_worker(
           data.node[:decode_budget],
           data.node[:decode_sup],
           byte_size(payload),
           work
         ) do
      :unavailable ->
        {:stop, {:shutdown, :decode_budget_unavailable}, data}

      :decode_error ->
        {:ok, data}

      {:mutated, _hash} ->
        Peer.misbehaving(data, "mutated block")

      {:processed, hash, outcome} ->
        data = Data.update_proto(data, &%{&1 | partials: Map.delete(&1.partials, hash)})
        finalize_block_outcome(data, hash, outcome, false)
    end
  end

  @doc """
  Core `ProcessBlock` + `MaybePunishNodeForBlock`. `rebuilt` marks a block
  rebuilt from a compact block (`force_processing = true`).
  """
  def process_block(%Data{} = data, %Block{} = b, rebuilt \\ false) do
    data = Data.update_proto(data, &%{&1 | partials: Map.delete(&1.partials, b.header.hash)})

    in_flight =
      data.node[:block_download] != nil and
        if(rebuilt,
          do:
            BlockDownload.rebuilt(
              data.node.block_download,
              self(),
              b.header.hash,
              byte_size(b.raw || <<>>)
            ),
          else:
            BlockDownload.received(
              data.node.block_download,
              self(),
              b.header.hash,
              byte_size(b.raw || <<>>)
            )
        )

    requested = rebuilt or in_flight
    ibd = Peer.initial_block_download?(data)

    outcome =
      submit_decoded_block(
        data.node[:chain_state],
        b,
        data.node.params,
        ibd,
        requested,
        self(),
        nil,
        nil,
        data.node[:script_engine] || Exnode.ScriptEngine.default()
      )

    if data.node[:block_download] != nil,
      do:
        BlockDownload.checked(
          data.node.block_download,
          self(),
          b.header.hash,
          outcome in [nil, {:ok, :connected}, {:ok, :stored}, {:ok, :duplicate}]
        )

    finalize_block_outcome(data, b.header.hash, outcome, rebuilt)
  end

  defp submit_decoded_block(cs, b, params, ibd, requested, peer, idx, prev, script_engine)

  defp submit_decoded_block(
         nil,
         _b,
         _params,
         _ibd,
         _requested,
         _peer,
         _idx,
         _prev,
         _script_engine
       ),
       do: nil

  defp submit_decoded_block(
         cs,
         %Block{} = b,
         params,
         ibd,
         requested,
         peer,
         idx,
         prev,
         script_engine
       ) do
    case ChainState.precheck_block(cs, b.header, requested) do
      :check ->
        # When `prev != nil`, `CompactBlock.mutated?/2` already verified both
        # the tx merkle root and witness malleation in this worker.
        checked =
          ChainState.check_block(b, params,
            check_merkle: prev == nil,
            script_engine: script_engine
          )

        if ibd and prev != nil and idx != nil and is_binary(b.raw) do
          contextual =
            if checked == :ok do
              {prev.hash,
               BlockRules.contextual_check_block(b, prev, params, idx, check_witness: false)}
            end

          pre =
            if checked == :ok, do: Archive.pre_encode_block(b, witness_omitted: false), else: nil

          ChainState.submit_raw_block(cs, b.header, b.raw,
            checked: checked,
            contextual: contextual,
            pre: pre,
            requested: requested,
            source: peer
          )
        else
          ChainState.submit_block(cs, b,
            checked: checked,
            defer: ibd,
            requested: requested,
            source: peer
          )
        end

      {:authenticate, prev_pc, check_witness?} ->
        has_wit? = Enum.any?(b.txs, & &1.has_witness)
        # When `prev != nil`, `CompactBlock.mutated?/2` already verified the tx
        # merkle root (and witness commitment whenever `check_witness?` or `has_wit?`).
        already_checked_merkle? = prev != nil and prev_pc != nil and prev.hash == prev_pc.hash

        auth_res =
          case ChainState.authenticate_block(b, prev_pc, params,
                 check_merkle: not already_checked_merkle?,
                 check_witness: check_witness?,
                 witness_checked: already_checked_merkle?
               ) do
            :ok -> {:ok, check_witness? or has_wit?}
            {:error, _} = err -> err
          end

        if ibd and prev != nil and idx != nil and is_binary(b.raw) do
          skip_wit? = not check_witness? and not has_wit?

          pre =
            if match?({:ok, _}, auth_res),
              do: Archive.pre_encode_block(b, witness_omitted: skip_wit?),
              else: nil

          ChainState.submit_raw_block(cs, b.header, b.raw,
            authenticated: auth_res,
            pre: pre,
            requested: requested,
            source: peer
          )
        else
          ChainState.submit_block(cs, b,
            authenticated: auth_res,
            defer: ibd,
            requested: requested,
            source: peer
          )
        end

      reply ->
        reply
    end
  end

  defp finalize_block_outcome(data, hash, outcome, rebuilt) do
    data =
      if rebuilt and outcome == {:ok, :stored},
        do:
          Data.update_proto(data, fn proto ->
            %{
              proto
              | rebuilt_deferred: record_rebuilt_deferred(data, hash)
            }
          end),
        else: data

    case outcome do
      {:error, {result, reason}} ->
        maybe_punish_for_block(data, result, "invalid block: #{reason}", rebuilt)

      reply ->
        data =
          if reply in [{:ok, :connected}, {:ok, :stored}],
            do: Peer.report_stats(data, %{last_block_time: Peer.now(data)}),
            else: data

        idx = Headers.index(data.node.headers)
        e = HeaderIndex.lookup(idx, hash)

        data =
          if e,
            do:
              Data.update_proto(data, fn proto ->
                %{
                  proto
                  | best_known: Peer.better(proto.best_known, e),
                    best_known_block: max(proto.best_known_block, e.height)
                }
              end),
            else: data

        # BIP152: a peer that delivers a new block becomes high-bandwidth.
        if reply == {:ok, :connected} and data.proto.provides_cmpct and
             data.node[:high_bandwidth] != nil and not Peer.initial_block_download?(data),
           do: HighBandwidth.select(data.node.high_bandwidth, self(), data.inbound)

        {:ok, maybe_request_blocks(data)}
    end
  end

  @doc "Core `ProcessMessage` `CMPCTBLOCK` (receive side)."
  def compact_block(%Data{proto: %Proto{provides_cmpct: false}} = data, _payload),
    do: {:ok, data}

  def compact_block(%Data{} = data, payload) do
    case CompactBlock.decode(payload) do
      {:error, why} -> Peer.dropped(data, "cmpctblock", why)
      {:ok, c} -> compact_block_decoded(data, c)
    end
  end

  @doc "Core `ProcessMessage` `BLOCKTXN` -> `ProcessCompactBlockTxns`."
  def block_txn(%Data{proto: %Proto{} = proto} = data, payload) do
    case CompactBlock.decode_blocktxn(payload) do
      {:error, why} ->
        Peer.dropped(data, "blocktxn", why)

      {:ok, hash, txs} ->
        case Map.pop(proto.partials, hash) do
          {nil, _} ->
            {:ok, data}

          {%{partial: partial}, rest} ->
            finish_rebuild(%{data | proto: %{proto | partials: rest}}, hash, partial, txs)
        end
    end
  end

  @doc "Expires timed-out or already-received partial compact block reconstructions."
  def expire_partials(%Data{proto: %Proto{partials: ps}} = data, _t) when map_size(ps) == 0,
    do: data

  def expire_partials(%Data{proto: %Proto{partials: ps}} = data, t) do
    have = ChainState.view_have_many(ChainState.view(data.node.chain_state), Map.keys(ps))

    Enum.reduce(ps, data, fn {hash, p}, acc ->
      cond do
        MapSet.member?(have, hash) ->
          if bd = acc.node[:block_download], do: BlockDownload.cancel(bd, self(), hash)
          Data.update_proto(acc, &%{&1 | partials: Map.delete(&1.partials, hash)})

        t - p.started >= @partial_timeout_s ->
          acc
          |> Data.update_proto(&%{&1 | partials: Map.delete(&1.partials, hash)})
          |> request_full_block(hash)

        true ->
          acc
      end
    end)
  end

  @doc "Core `MaybePunishNodeForBlock`."
  def maybe_punish_for_block(data, result, msg, via_compact \\ false) do
    case Outcome.peer_action(result, data.inbound, via_compact) do
      :misbehaving -> Peer.misbehaving(data, msg)
      :ignore -> {:ok, data}
    end
  end

  # --- internal helpers -------------------------------------------------------

  defp block_getdata_items(headers_name, cs, hashes) do
    policy = cs && ChainState.view_policy(ChainState.view(cs))

    if policy != nil and policy.milestone_skip_witness and headers_name != nil do
      idx = Headers.index(headers_name)

      Enum.map(hashes, fn hash ->
        entry = HeaderIndex.lookup(idx, hash)
        skip_wit? = entry != nil and Policy.skip_witness?(policy, idx, entry)
        %{type: :block, witness: not skip_wit?, hash: hash}
      end)
    else
      Enum.map(hashes, &%{type: :block, witness: true, hash: &1})
    end
  end

  defp compact_block_decoded(data, c) do
    idx = Headers.index(data.node.headers)
    prev = HeaderIndex.lookup(idx, c.header.prev_hash)

    cond do
      prev == nil ->
        {:ok,
         if(Peer.initial_block_download?(data),
           do: data,
           else:
             HeadersHandler.maybe_send_getheaders(
               data,
               HeaderIndex.locator(idx, HeaderIndex.best(idx))
             )
         )}

      prev.chain_work + Pow.bits_proof(c.header.bits) <
          HeadersHandler.anti_dos_work_threshold(data) ->
        {:ok, data}

      true ->
        new_header? = HeaderIndex.lookup(idx, c.header.hash) == nil

        case Headers.process_headers(data.node.headers, [c.header],
               min_pow_checked: true,
               now: Peer.now(data)
             ) do
          {:error, {result, reason}, _} ->
            maybe_punish_for_block(data, result, "invalid header via cmpctblock: #{reason}", true)

          {:error, {result, reason}} ->
            maybe_punish_for_block(data, result, "invalid header via cmpctblock: #{reason}", true)

          {:ok, _} ->
            compact_block_header_ok(data, c, new_header?)
        end
    end
  end

  defp compact_block_header_ok(data, c, new_header?) do
    hash = c.header.hash
    idx = Headers.index(data.node.headers)
    e = HeaderIndex.lookup(idx, hash)
    view = ChainState.view(data.node.chain_state)
    tip = ChainState.view_tip(view)
    tip_e = HeaderIndex.lookup(idx, tip.hash)

    # Core ProcessMessage CMPCTBLOCK (net_processing.cpp:4865):
    # a new header with more work than our tip refreshes last_block_announcement.
    data =
      if new_header? and e != nil and tip_e != nil and e.chain_work > tip_e.chain_work,
        do: Peer.report_stats(data, %{last_block_announcement: Peer.now(data)}),
        else: data

    data =
      Data.update_proto(data, fn proto ->
        %{
          proto
          | best_known: Peer.better(proto.best_known, e),
            best_known_block: max(proto.best_known_block, e.height)
        }
      end)

    proto = data.proto

    cond do
      MapSet.member?(ChainState.view_have_many(view, [hash]), hash) ->
        {:ok, data}

      Map.has_key?(proto.partials, hash) or hash in proto.cmpct_seen ->
        {:ok, data}

      true ->
        {owner, already_in_flight, checking} = block_in_flight(data, hash)
        from_this_peer = owner == self()

        cond do
          checking ->
            {:ok, data}

          not from_this_peer and not proto.hb_selected ->
            {:ok, data}

          e.chain_work <= tip_e.chain_work ->
            {:ok, if(from_this_peer, do: request_full_block(data, hash), else: data)}

          not already_in_flight and not can_direct_fetch?(data, tip_e) ->
            {:ok, data}

          e.height > tip.height + 2 ->
            {:ok, maybe_request_blocks(data)}

          map_size(proto.partials) >= @max_partials ->
            {:ok, request_full_block(data, hash)}

          true ->
            data =
              Data.update_proto(data, fn p ->
                %{p | cmpct_seen: Enum.take([hash | p.cmpct_seen], @max_cmpct_seen)}
              end)

            rebuild(data, c)
        end
    end
  end

  defp block_in_flight(%Data{node: %{block_download: bd}}, hash) when bd != nil do
    case BlockDownload.in_flight_state(bd, hash) do
      nil -> {nil, false, false}
      {:requested, peer} -> {peer, true, false}
      {:checking, peer} -> {peer, true, true}
    end
  end

  defp block_in_flight(_data, _hash), do: {nil, false, false}

  defp can_direct_fetch?(data, tip_e),
    do: tip_e.time > Peer.now(data) - data.p.pow_target_spacing * 20

  defp rebuild(data, c) do
    mp = data.node[:mempool]

    match = fn keys, ids ->
      if mp, do: Mempool.match_short_ids(mp, keys, ids), else: %{}
    end

    case CompactBlock.init(c, match) do
      :invalid ->
        Peer.misbehaving(data, "invalid compact block")

      :failed ->
        {:ok, request_full_block(data, c.header.hash)}

      {:ok, partial} ->
        case CompactBlock.missing(partial) do
          [] ->
            finish_rebuild(data, c.header.hash, partial, [])

          gaps ->
            if mark_in_flight(data, c.header.hash) do
              data =
                data
                |> Peer.push({:getblocktxn, CompactBlock.encode_getblocktxn(c.header.hash, gaps)})
                |> Data.update_proto(fn p ->
                  %{
                    p
                    | partials:
                        Map.put(p.partials, c.header.hash, %{
                          partial: partial,
                          started: Peer.now(data)
                        })
                  }
                end)

              {:ok, data}
            else
              {:ok, data}
            end
        end
    end
  end

  defp finish_rebuild(data, hash, partial, txs) do
    idx = Headers.index(data.node.headers)
    prev = HeaderIndex.lookup(idx, partial.header.prev_hash)
    segwit? = prev == nil or prev.height + 1 >= data.p.segwit_height

    case CompactBlock.fill(partial, txs, segwit?) do
      {:ok, b} ->
        Logger.info(
          "compact block #{Hash.to_hex(hash)} rebuilt: #{length(b.txs)} txs, #{length(txs)} requested"
        )

        process_block(data, b, true)

      :invalid ->
        Peer.misbehaving(data, "invalid compact block txns")

      :failed ->
        {:ok, request_full_block(data, hash)}
    end
  end

  defp request_full_block(data, hash) do
    if mark_in_flight(data, hash),
      do: Peer.push(data, {:getdata, [%{type: :block, witness: true, hash: hash}]}),
      else: data
  end

  defp mark_in_flight(data, hash) do
    if bd = data.node[:block_download], do: BlockDownload.mark(bd, self(), hash), else: true
  end

  defp record_rebuilt_deferred(%Data{proto: %Proto{rebuilt_deferred: existing}} = data, hash) do
    list =
      if hash in existing,
        do: existing,
        else: [hash | existing]

    if length(list) > @max_rebuilt_deferred do
      list = prune_rebuilt_deferred(data, list)
      Enum.take(list, @max_rebuilt_deferred)
    else
      list
    end
  end

  defp prune_rebuilt_deferred(%Data{node: %{chain_state: cs}}, list)
       when is_atom(cs) and cs != nil do
    case ChainState.view(cs) do
      nil ->
        list

      view ->
        # Only prune blocks that have already been archived (and are no longer
        # held for deferred validation): a failed block that was unheld while
        # its {:block_checked, h, {:error, _}} is still in our mailbox is NOT
        # archived, so it stays tracked in rebuilt_deferred.
        try do
          reader = ChainState.view_reader(view)

          Enum.reject(list, fn h ->
            not :ets.member(view, {:held, h}) and Exnode.Archive.have_block_data?(reader, h)
          end)
        rescue
          ArgumentError -> list
        catch
          :exit, _ -> list
        end
    end
  end

  defp prune_rebuilt_deferred(_st, list), do: list
end
