defmodule Exnode.BulkIBD.Receiver do
  @moduledoc """
  Lightweight P2P block receiver for `Exnode.BulkIBD.P2P` (Phase 1).

  Owns the `Exnode.BulkIBD` Phase 1 session (keeping all `:prim_file` segment
  and metadata handles on their controlling process) and implements the minimal
  `Exnode.Chain.State` P2P surface (`Exnode.Chain.View`, `:precheck_block`,
  `{:submit, block, opts}`, `:tip`, `{:have?, hash}`, `{:have_many, hashes}`).

  Out-of-order blocks within the active download window are held in memory in
  `reorder` and drained contiguously into `Exnode.BulkIBD.append_session_block/6`.
  Their pre-encoded size is reported to `:block_download` with
  `Exnode.P2P.BlockDownload.set_held_bytes/2`, so the buffer counts against the
  download byte budget instead of growing while the window's first block is
  missing.
  Once `milestone.height` is spooled, the receiver closes Phase 1 on its own
  process (`BulkIBD.close_phase1_session/1`) and sends the process-independent
  `phase1_bundle` to its owner so the P2P supervisor can stop and Phase 2 can
  run immediately.
  """

  use GenServer
  require Logger

  alias Exnode.{Archive, BulkIBD}
  alias Exnode.Chain.{HeaderIndex, Headers, View}
  alias Exnode.Codec.{Block, Header}
  alias Exnode.Node.Runtime
  alias Exnode.P2P.BlockDownload
  alias Exnode.Store.Guard
  alias Exnode.Validation.Block, as: BlockRules
  alias Exnode.Validation.{Milestone, Policy}

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))

  @doc "Returns live Phase 1 progress counters."
  def progress(server), do: GenServer.call(server, :progress, 5_000)

  @impl true
  def init(opts) do
    Process.flag(:message_queue_data, :off_heap)
    Process.flag(:trap_exit, true)

    name = Keyword.fetch!(opts, :name)
    chain_dir = Keyword.fetch!(opts, :chain_dir)
    params = Keyword.fetch!(opts, :params)
    milestone = Keyword.fetch!(opts, :milestone)
    bulk_opts = Keyword.get(opts, :bulk_opts, [])

    case BulkIBD.open_session(chain_dir, params, milestone, bulk_opts) do
      {:ok, session} ->
        skip_wit? = session.cfg.skip_witness?
        prune_keep = session.cfg.prune_keep

        policy =
          Policy.new(
            [
              sync_mode: :milestone,
              milestone: milestone,
              prune_witness: skip_wit?,
              prune_keep: prune_keep,
              milestone_skip_witness: skip_wit?
            ],
            params
          )

        view = View.new(session.kv, name)
        View.publish(view, session.archive)
        View.put_policy(view, policy)

        Logger.info(
          "bulk milestone IBD started: target=#{Milestone.format(milestone)} " <>
            "skip_witness=#{skip_wit?} buckets=#{session.cfg.buckets} " <>
            "spend_ranges=#{session.cfg.spend_ranges} undo_buckets=#{session.cfg.undo_buckets}"
        )

        {:ok,
         %{
           name: name,
           owner: Keyword.fetch!(opts, :owner),
           ref: Keyword.fetch!(opts, :ref),
           headers: Keyword.fetch!(opts, :headers),
           listeners: Keyword.get(opts, :listeners, []),
           block_download: Keyword.get(opts, :block_download),
           params: params,
           milestone: milestone,
           policy: policy,
           view: view,
           session: session,
           reorder: %{},
           reorder_hashes: %{},
           # Pre-encoded bytes held in `reorder`, last value reported.
           reorder_bytes: 0,
           reported_bytes: 0,
           tip: %{id: 0, height: 0, hash: params.genesis.header.hash},
           txs_spooled: 0,
           completed: false,
           failed: nil
         }}

      {:error, reason} ->
        {:stop, {:open_session_failed, reason}}
    end
  end

  @impl true
  def handle_call(:tip, _from, st), do: {:reply, st.tip, st}

  def handle_call({:have?, hash}, _from, st),
    do: {:reply, View.view_have?(st.view, hash), st}

  def handle_call({:have_many, hashes}, _from, st),
    do: {:reply, View.view_have_many(st.view, hashes), st}

  def handle_call(:progress, _from, st) do
    {:reply,
     %{
       height: st.tip.height,
       target: st.milestone.height,
       buffered: map_size(st.reorder),
       buffered_bytes: st.reorder_bytes,
       txs: st.txs_spooled,
       completed: st.completed
     }, st}
  end

  def handle_call({:precheck_block, %Header{} = header, _requested}, _from, st) do
    cond do
      st.completed or st.failed != nil or st.session == nil ->
        {:reply, {:ok, :duplicate}, st}

      true ->
        idx = Headers.index(st.headers)

        case HeaderIndex.lookup(idx, header.hash) do
          nil ->
            {:reply, {:error, :unknown_header}, st}

          entry ->
            cond do
              entry.height <= st.tip.height or Map.has_key?(st.reorder_hashes, header.hash) ->
                {:reply, {:ok, :duplicate}, st}

              entry.height > st.milestone.height ->
                {:reply, {:ok, :duplicate}, st}

              Milestone.decide(st.milestone, idx, entry) != :milestone ->
                {:reply, {:ok, :duplicate}, st}

              true ->
                skip_wit? = Policy.skip_witness?(st.policy, idx, entry)
                {:reply, {:authenticate, HeaderIndex.prev(idx, entry), not skip_wit?}, st}
            end
        end
    end
  end

  def handle_call({:submit, %Block{} = b, o}, _from, st) do
    cond do
      st.completed or st.failed != nil or st.session == nil ->
        {:reply, {:ok, :duplicate}, st}

      true ->
        handle_submit(b, o, st)
    end
  end

  @impl true
  def terminate(_reason, st) do
    Runtime.delete_handle({Exnode.Chain.State, st.name})

    if st.session != nil do
      BulkIBD.abort_session(st.session)
    end

    :ok
  end

  defp handle_submit(%Block{} = b, o, st) do
    idx = Headers.index(st.headers)
    hash = b.header.hash

    case HeaderIndex.lookup(idx, hash) do
      nil ->
        {:reply, {:error, :unknown_header}, st}

      entry ->
        cond do
          entry.height <= st.tip.height or Map.has_key?(st.reorder_hashes, hash) ->
            {:reply, {:ok, :duplicate}, st}

          entry.height > st.milestone.height or
              Milestone.decide(st.milestone, idx, entry) != :milestone ->
            {:reply, {:ok, :duplicate}, st}

          true ->
            case resolve_preencoded(b, o, entry, idx, st) do
              {:ok, pre, wit_omitted?} ->
                header_bin = Header.encode(b.header)
                View.hold(st.view, hash)

                st = %{
                  st
                  | reorder:
                      Map.put(st.reorder, entry.height, {b.header, header_bin, pre, wit_omitted?}),
                    reorder_hashes: Map.put(st.reorder_hashes, hash, entry.height),
                    reorder_bytes: st.reorder_bytes + held_size(header_bin, pre)
                }

                prev_h = st.tip.height
                st = st |> drain_reorder() |> report_held_bytes()
                outcome = if st.tip.height > prev_h, do: {:ok, :connected}, else: {:ok, :stored}
                {:reply, outcome, st}

              {:error, _} = err ->
                {:reply, err, st}
            end
        end
    end
  end

  defp resolve_preencoded(_b, %{pre: pre, authenticated: {:ok, _}}, _entry, _idx, _st)
       when is_map(pre) do
    {:ok, pre, pre.witness_omitted}
  end

  defp resolve_preencoded(_b, %{authenticated: {:error, _} = err}, _entry, _idx, _st), do: err

  defp resolve_preencoded(%Block{} = b, _o, entry, idx, st) do
    skip_wit? = Policy.skip_witness?(st.policy, idx, entry)

    with {:ok, decoded} <- ensure_decoded(b),
         has_wit? = Enum.any?(decoded.txs, & &1.has_witness),
         check_wit? = not skip_wit? or has_wit?,
         :ok <-
           BlockRules.authenticate_block(decoded, %{height: entry.height - 1}, st.params,
             check_witness: check_wit?
           ) do
      wo? = skip_wit? and not has_wit?
      {:ok, Archive.pre_encode_block(decoded, witness_omitted: wo?), wo?}
    end
  end

  defp ensure_decoded(%Block{txs: txs} = b) when is_list(txs), do: {:ok, b}

  defp ensure_decoded(%Block{raw: raw}) when is_binary(raw) do
    Block.decode_exact(raw)
  end

  defp drain_reorder(%{completed: true} = st), do: st
  defp drain_reorder(%{failed: f} = st) when f != nil, do: st

  defp drain_reorder(st) do
    next_h = st.tip.height + 1

    case Map.pop(st.reorder, next_h) do
      {nil, _reorder} ->
        st

      {{header, header_bin, pre, wit_omitted?}, reorder} ->
        reorder_hashes = Map.delete(st.reorder_hashes, header.hash)
        reorder_bytes = st.reorder_bytes - held_size(header_bin, pre)

        case BulkIBD.append_session_block(
               st.session,
               next_h,
               header,
               header_bin,
               pre,
               wit_omitted?
             ) do
          {:ok, session, flushed_hashes} ->
            tip = %{id: next_h, height: next_h, hash: header.hash}
            View.put_tip(st.view, tip)

            if flushed_hashes != [] do
              View.unhold_many(st.view, flushed_hashes)
            end

            notify(st.listeners, {:block_connected, header.hash, next_h})

            st = %{
              st
              | session: session,
                reorder: reorder,
                reorder_hashes: reorder_hashes,
                reorder_bytes: reorder_bytes,
                tip: tip,
                txs_spooled: session.txs_spooled
            }

            if next_h == st.milestone.height do
              finish_phase1_on_owner(st)
            else
              drain_reorder(st)
            end

          {:error, reason} ->
            BulkIBD.abort_session(st.session)
            send(st.owner, {:bulk_phase1_failed, st.ref, reason})

            %{
              st
              | session: nil,
                reorder: reorder,
                reorder_hashes: reorder_hashes,
                reorder_bytes: reorder_bytes,
                failed: reason
            }
        end
    end
  end

  defp held_size(header_bin, pre), do: byte_size(header_bin) + Archive.pre_encode_bytes(pre)

  defp report_held_bytes(%{block_download: nil} = st), do: st
  defp report_held_bytes(%{reorder_bytes: b, reported_bytes: b} = st), do: st

  defp report_held_bytes(st) do
    BlockDownload.set_held_bytes(st.block_download, st.reorder_bytes)
    %{st | reported_bytes: st.reorder_bytes}
  end

  defp finish_phase1_on_owner(st) do
    case BulkIBD.close_phase1_session(st.session) do
      {:ok, bundle} ->
        # Before the owner knows: this process may exit at any time after.
        Guard.hold!(bundle.guard, st.owner)
        send(st.owner, {:bulk_phase1_done, st.ref, bundle})
        %{st | session: nil, completed: true}

      {:error, reason} ->
        send(st.owner, {:bulk_phase1_failed, st.ref, reason})
        %{st | session: nil, failed: reason}
    end
  end

  defp notify(listeners, msg) do
    for l <- listeners do
      case l do
        pid when is_pid(pid) -> send(pid, msg)
        name when is_atom(name) -> if pid = Process.whereis(name), do: send(pid, msg)
      end
    end

    :ok
  end
end
