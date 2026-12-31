defmodule Exnode.Lab.Peer do
  @moduledoc """
  A scripted P2P peer: a process that dials a node, completes the handshake
  and then behaves. It answers pings, and serves `getheaders` and `getdata`
  from its chain (`Exnode.Lab.Chain`) and txs. Misbehaviour is an option
  (`:withhold`), not a hand-written loop.

  What the node sent is kept in order, with a cursor: `Exnode.Lab.assert_sent/2`
  moves it past the message it found, `Exnode.Lab.refute_sent/2` looks at
  everything after it. Nothing here waits: a scenario's steps end with
  everything idle (`Exnode.Lab.settle/1`), so what is not in yet is not coming.
  """
  use GenServer, restart: :temporary

  alias Exnode.Codec.CompactSize
  alias Exnode.Lab.{Chain, Coverage, Timeline}
  alias Exnode.P2P.{CompactBlock, Connman, Frame, Message}
  alias Exnode.Test.{Coins, FakePeer}

  @magic Exnode.ChainParams.get(:regtest).magic
  @max_announced Message.max_headers_results()

  defstruct [:pid, :name, :lab, :real_time]

  # --- API (scenarios use the functions of Exnode.Lab) -------------------------

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts)

  @doc "Whether the handshake is complete."
  def ready?(peer), do: call(peer, :ready?)

  @doc "Sends `msgs` (one or a list) in one write."
  def deliver(peer, msgs), do: call(peer, {:deliver, List.wrap(msgs)})

  @doc "From now on it has `chain`, whose blocks after its last one it announces."
  def announce(peer, chain), do: call(peer, {:announce, chain})

  @doc """
  The first message after the cursor for which `fun` is true; the cursor moves
  past it. `{:error, unread}`: none, and the cursor stays.
  """
  def find(peer, fun), do: call(peer, {:find, fun})

  @doc "The messages after the cursor, which moves past them."
  def take(peer), do: call(peer, :take)

  @doc "Hashes of the blocks it sent when asked."
  def served(peer), do: call(peer, :served)

  @doc "The node's reason for ending the connection, nil while it is open."
  def ended(peer), do: call(peer, :ended)

  defp call(%__MODULE__{pid: pid}, request), do: GenServer.call(pid, request)

  # --- Server ------------------------------------------------------------------

  @impl true
  def init(opts) do
    node = Keyword.fetch!(opts, :node)
    sock = FakePeer.dial(node.port, handshake: false)
    {:ok, {_, local_port}} = :inet.sockname(sock)

    chain = Keyword.get(opts, :chain)

    st = %{
      sock: sock,
      node: node,
      local_port: local_port,
      name: Keyword.fetch!(opts, :name),
      timeline: Keyword.fetch!(opts, :timeline),
      chain: chain,
      # Keep blocks from earlier chains too: a node that saw an equal-work tip
      # before a new announce can still ask for it by hash.
      blocks: chain_blocks(chain),
      txs:
        opts
        |> Keyword.get(:txs, [])
        |> Enum.flat_map(&[{&1.txid, &1}, {&1.wtxid, &1}])
        |> Map.new(),
      withhold: opts |> Keyword.get(:withhold, []) |> MapSet.new(& &1.header.hash),
      buf: <<>>,
      # Messages after the cursor, newest first.
      inbox: [],
      served: MapSet.new(),
      node_ref: nil,
      ready: false,
      # nil | :unknown (closed before we could watch the node's side) | reason
      ended: nil
    }

    version = FakePeer.version(Keyword.get(opts, :version, %{}))
    st = push(st, [{:version, version}] ++ Keyword.get(opts, :features, []) ++ [:verack])

    case :inet.setopts(sock, active: true, nodelay: true) do
      :ok -> {:ok, st}
      # Closed by the node already.
      {:error, _} -> {:ok, ended(st, :unknown)}
    end
  end

  @impl true
  def handle_call({:deliver, msgs}, _from, st), do: {:reply, :ok, push(st, msgs)}

  def handle_call({:announce, chain}, _from, st) do
    locator = if st.chain, do: [Chain.tip(st.chain).hash], else: []
    blocks = Map.merge(st.blocks, chain_blocks(chain))
    {:reply, :ok, announce_headers(%{st | chain: chain, blocks: blocks}, locator)}
  end

  def handle_call({:find, fun}, _from, st) do
    case Enum.split_while(Enum.reverse(st.inbox), &(not fun.(&1))) do
      {_, [msg | rest]} -> {:reply, {:ok, msg}, %{st | inbox: Enum.reverse(rest)}}
      {unread, []} -> {:reply, {:error, unread}, st}
    end
  end

  def handle_call(:take, _from, st), do: {:reply, Enum.reverse(st.inbox), %{st | inbox: []}}
  def handle_call(:ready?, _from, st), do: {:reply, st.ready, st}
  def handle_call(:served, _from, st), do: {:reply, st.served, st}
  def handle_call(:ended, _from, st), do: {:reply, st.ended, st}

  @impl true
  def handle_info({:tcp, sock, data}, %{sock: sock} = st),
    do: {:noreply, read(%{st | buf: st.buf <> data})}

  # The node's reason follows in its :DOWN message, if we watch it.
  def handle_info({closed, sock}, %{sock: sock} = st) when closed == :tcp_closed,
    do: {:noreply, if(st.node_ref, do: st, else: ended(st, :unknown))}

  def handle_info({:tcp_error, sock, _reason}, %{sock: sock} = st), do: {:noreply, st}

  def handle_info({:DOWN, ref, :process, _, reason}, %{node_ref: ref} = st) do
    reason = with {:shutdown, why} <- reason, do: why
    {:noreply, ended(st, reason)}
  end

  # --- Protocol ----------------------------------------------------------------

  defp read(st) do
    case Frame.decode(@magic, st.buf) do
      {:ok, cmd, payload, rest} ->
        msg = decode(cmd, payload)
        Timeline.add(st.timeline, st.name, {:received, msg})
        Coverage.add(st.node.kind, {:from_node, command(msg)})
        read(react(%{st | buf: rest, inbox: [msg | st.inbox]}, msg))

      :more ->
        st

      bad ->
        raise "peer #{st.name}: the node sent a bad frame: #{inspect(bad, limit: 20)}"
    end
  end

  defp react(st, :verack) do
    # Inbound for the node, which registers the connection before it speaks:
    # its process, if in this VM, is found by our port.
    pid =
      st.node[:n] &&
        Enum.find_value(Connman.peers(st.node.n.connman), fn {pid, info} ->
          match?({_, port} when port == st.local_port, info.target) && pid
        end)

    st = %{st | ready: true, node_ref: pid && Process.monitor(pid)}

    if st.chain, do: announce_headers(st, []), else: st
  end

  defp react(st, {:ping, nonce}) when nonce != nil, do: push(st, [{:pong, nonce}])

  defp react(%{chain: %Chain{} = chain} = st, {:getheaders, %{locator: loc, hash_stop: stop}}),
    do: push(st, [{:headers, Chain.headers_after(chain, loc, stop)}])

  defp react(st, {:getdata, items}) do
    txs =
      for %{type: type, hash: hash} <- items,
          type in [:tx, :wtx],
          tx = st.txs[hash],
          do: {:tx, Coins.raw(tx)}

    blocks =
      for %{type: type, hash: hash} <- items,
          type in [:block, :cmpct_block],
          not MapSet.member?(st.withhold, hash),
          block = st.blocks[hash],
          do: {type, block}

    st = push(st, txs ++ Enum.map(blocks, &block_msg/1))
    %{st | served: Enum.into(blocks, st.served, fn {_, block} -> block.header.hash end)}
  end

  defp react(st, _msg), do: st

  defp chain_blocks(nil), do: %{}

  defp chain_blocks(%Chain{blocks: blocks}),
    do: Map.new(blocks, fn {_height, block} -> {block.header.hash, block} end)

  defp announce_headers(st, locator) do
    case Chain.headers_after(st.chain, locator) do
      [] -> st
      headers -> push(st, [{:headers, Enum.take(headers, @max_announced)}])
    end
  end

  defp block_msg({:block, block}), do: {:block, block.raw}

  defp block_msg({:cmpct_block, block}),
    do: {:cmpctblock, block |> CompactBlock.from_block(0) |> CompactBlock.encode()}

  # What only a client gets, so that the node cannot decode it.
  defp decode("cfilter", <<type, hash::binary-size(32), rest::binary>>) do
    {filter, ""} = CompactSize.decode_bytes(rest)
    {:cfilter, %{filter_type: type, block_hash: hash, filter: filter}}
  end

  defp decode("cfheaders", <<type, stop::binary-size(32), prev::binary-size(32), rest::binary>>),
    do:
      {:cfheaders,
       %{filter_type: type, stop_hash: stop, prev_header: prev, filter_hashes: take_hashes(rest)}}

  defp decode("cfcheckpt", <<type, stop::binary-size(32), rest::binary>>),
    do: {:cfcheckpt, %{filter_type: type, stop_hash: stop, headers: take_hashes(rest)}}

  defp decode(cmd, payload) do
    case Message.decode(cmd, payload) do
      {:ok, msg} -> msg
      _ -> {:undecoded, {cmd, payload}}
    end
  end

  defp take_hashes(bin) do
    {count, rest} = CompactSize.decode(bin)
    ^count = div(byte_size(rest), 32)
    for <<hash::binary-size(32) <- rest>>, do: hash
  end

  defp push(st, []), do: st

  defp push(st, msgs) do
    # A send failing because the node closed the connection shows as its end.
    _ = FakePeer.send_msgs(st.sock, msgs, @magic)

    for msg <- msgs do
      Timeline.add(st.timeline, st.name, {:sent, msg})
      Coverage.add(st.node.kind, {:to_node, command(msg)})
    end

    st
  end

  defp command(msg) when is_atom(msg), do: msg
  defp command(msg), do: elem(msg, 0)

  defp ended(st, reason) do
    Timeline.add(st.timeline, st.name, {:disconnected, reason})
    %{st | ended: reason}
  end
end
