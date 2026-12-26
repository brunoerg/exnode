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

  alias Exnode.Lab.{Chain, Timeline}
  alias Exnode.P2P.{Connman, Frame, Message}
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

    st = %{
      sock: sock,
      node: node,
      local_port: local_port,
      name: Keyword.fetch!(opts, :name),
      timeline: Keyword.fetch!(opts, :timeline),
      chain: Keyword.get(opts, :chain),
      txs: opts |> Keyword.get(:txs, []) |> Map.new(&{&1.txid, &1}),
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
    st = push(st, [{:version, version}, :verack])
    :ok = :inet.setopts(sock, active: true, nodelay: true)
    {:ok, st}
  end

  @impl true
  def handle_call({:deliver, msgs}, _from, st), do: {:reply, :ok, push(st, msgs)}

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
        msg =
          case Message.decode(cmd, payload) do
            {:ok, msg} -> msg
            _ -> {:undecoded, {cmd, payload}}
          end

        Timeline.add(st.timeline, st.name, {:received, msg})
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

    case st.chain && Chain.headers_after(st.chain, []) do
      headers when headers in [nil, []] -> st
      headers -> push(st, [{:headers, Enum.take(headers, @max_announced)}])
    end
  end

  defp react(st, {:ping, nonce}) when nonce != nil, do: push(st, [{:pong, nonce}])

  defp react(%{chain: %Chain{} = chain} = st, {:getheaders, %{locator: loc, hash_stop: stop}}),
    do: push(st, [{:headers, Chain.headers_after(chain, loc, stop)}])

  defp react(st, {:getdata, items}) do
    txs = for %{type: :tx, hash: hash} <- items, tx = st.txs[hash], do: {:tx, Coins.raw(tx)}

    blocks =
      for %{type: :block, hash: hash} <- items,
          chain = st.chain,
          not MapSet.member?(st.withhold, hash),
          block = Chain.block(chain, hash),
          do: block

    st = push(st, txs ++ Enum.map(blocks, &{:block, &1.raw}))
    %{st | served: Enum.into(blocks, st.served, & &1.header.hash)}
  end

  defp react(st, _msg), do: st

  defp push(st, []), do: st

  defp push(st, msgs) do
    # A send failing because the node closed the connection shows as its end.
    _ = FakePeer.send_msgs(st.sock, msgs, @magic)
    for msg <- msgs, do: Timeline.add(st.timeline, st.name, {:sent, msg})
    st
  end

  defp ended(st, reason) do
    Timeline.add(st.timeline, st.name, {:disconnected, reason})
    %{st | ended: reason}
  end
end
