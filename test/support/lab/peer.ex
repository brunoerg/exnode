defmodule Exnode.Lab.Peer do
  @moduledoc """
  A scripted P2P peer: a process that dials a node, completes the handshake
  and then behaves. It answers pings, and serves `getheaders` and `getdata`
  from its chain (`Exnode.Lab.Chain`). Misbehaviour is an option
  (`:withhold`), not a hand-written loop.

  What the node sent is kept in order, with a cursor: `Exnode.Lab.assert_sent/3`
  moves it past the message it found, `Exnode.Lab.refute_sent/2` looks at
  everything after it. Waiting is on events, never by polling.
  """
  use GenServer, restart: :temporary

  alias Exnode.Lab.{Chain, Timeline}
  alias Exnode.P2P.{Connman, Frame, Message}
  alias Exnode.Test.FakePeer

  @magic Exnode.ChainParams.get(:regtest).magic
  @max_announced Message.max_headers_results()

  defstruct [:pid, :name]

  # --- API (scenarios use the functions of Exnode.Lab) -------------------------

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts)

  @doc "Waits for the handshake to complete."
  def await_ready(peer, timeout), do: call(peer, {:wait, :ready, timeout})

  @doc "Sends `msgs` (one or a list) in one write."
  def deliver(peer, msgs), do: call(peer, {:deliver, List.wrap(msgs)})

  @doc "Waits for a message for which `fun` is true; the cursor moves past it."
  def await_message(peer, fun, timeout), do: call(peer, {:wait, {:message, fun}, timeout})

  @doc """
  Pings the node and returns, once the pong is in, the messages after the
  cursor that came before it. `:take` moves the cursor past them, `:keep`
  leaves it.
  """
  def barrier(peer, mode, timeout) when mode in [:take, :keep] do
    nonce = System.unique_integer([:positive])
    call(peer, {:barrier, nonce, mode, timeout})
  end

  @doc "Waits for the connection to end. `{:ok, reason}`: the node's reason."
  def await_disconnect(peer, timeout), do: call(peer, {:wait, :disconnect, timeout})

  @doc "Sends `{ref, hash}` to the caller for each of `hashes` served, now or later."
  def subscribe_served(peer, hashes, ref),
    do: call(peer, {:subscribe_served, MapSet.new(hashes), ref})

  defp call(%__MODULE__{pid: pid}, request), do: GenServer.call(pid, request, :infinity)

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
      withhold: opts |> Keyword.get(:withhold, []) |> MapSet.new(& &1.header.hash),
      buf: <<>>,
      # Messages after the cursor, newest first.
      inbox: [],
      served: MapSet.new(),
      subscribers: [],
      waiters: [],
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

  def handle_call({:wait, what, timeout}, from, st), do: {:noreply, wait(st, what, timeout, from)}

  def handle_call({:barrier, nonce, mode, timeout}, from, st) do
    st = push(st, [{:ping, nonce}])
    {:noreply, wait(st, {:barrier, nonce, mode}, timeout, from)}
  end

  def handle_call({:subscribe_served, hashes, ref}, {pid, _}, st) do
    for hash <- MapSet.intersection(hashes, st.served), do: send(pid, {ref, hash})
    {:reply, :ok, %{st | subscribers: [{pid, ref, hashes} | st.subscribers]}}
  end

  @impl true
  def handle_info({:tcp, sock, data}, %{sock: sock} = st),
    do: {:noreply, %{st | buf: st.buf <> data} |> read() |> settle_waiters()}

  # The node's reason follows in its :DOWN message, if we watch it.
  def handle_info({closed, sock}, %{sock: sock} = st) when closed == :tcp_closed,
    do: {:noreply, if(st.node_ref, do: st, else: ended(st, :unknown))}

  def handle_info({:tcp_error, sock, _reason}, %{sock: sock} = st), do: {:noreply, st}

  def handle_info({:DOWN, ref, :process, _, reason}, %{node_ref: ref} = st) do
    reason = with {:shutdown, why} <- reason, do: why
    {:noreply, ended(st, reason)}
  end

  def handle_info({:wait_timeout, ref}, st) do
    {expired, waiters} = Enum.split_with(st.waiters, &(&1.ref == ref))
    for w <- expired, do: GenServer.reply(w.from, {:error, :timeout, seen(st)})
    {:noreply, %{st | waiters: waiters}}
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
    # its process is found by our port.
    pid =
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

  defp react(%{chain: %Chain{} = chain} = st, {:getdata, items}) do
    blocks =
      for %{type: :block, hash: hash} <- items,
          not MapSet.member?(st.withhold, hash),
          block = Chain.block(chain, hash),
          do: block

    st = push(st, Enum.map(blocks, &{:block, &1.raw}))
    Enum.reduce(blocks, st, &served(&2, &1.header.hash))
  end

  defp react(st, _msg), do: st

  defp served(st, hash) do
    for {pid, ref, hashes} <- st.subscribers,
        MapSet.member?(hashes, hash),
        do: send(pid, {ref, hash})

    %{st | served: MapSet.put(st.served, hash)}
  end

  defp push(st, []), do: st

  defp push(st, msgs) do
    # A send failing because the node closed the connection shows as its end.
    _ = FakePeer.send_msgs(st.sock, msgs, @magic)
    for msg <- msgs, do: Timeline.add(st.timeline, st.name, {:sent, msg})
    st
  end

  defp ended(st, reason) do
    Timeline.add(st.timeline, st.name, {:disconnected, reason})
    settle_waiters(%{st | ended: reason})
  end

  # --- Waiting -----------------------------------------------------------------

  defp wait(st, what, timeout, from) do
    ref = make_ref()
    timer = Process.send_after(self(), {:wait_timeout, ref}, timeout)
    waiter = %{ref: ref, what: what, from: from, timer: timer}
    settle_waiters(%{st | waiters: st.waiters ++ [waiter]})
  end

  defp settle_waiters(st) do
    Enum.reduce(st.waiters, %{st | waiters: []}, fn w, st ->
      case check(w.what, st) do
        {:done, reply, st} ->
          Process.cancel_timer(w.timer)
          GenServer.reply(w.from, reply)
          st

        :wait ->
          %{st | waiters: st.waiters ++ [w]}
      end
    end)
  end

  defp check(:ready, %{ready: true} = st), do: {:done, :ok, st}

  defp check(:disconnect, %{ended: reason} = st) when reason != nil,
    do: {:done, {:ok, reason}, st}

  defp check({:message, fun}, st) do
    case Enum.split_while(Enum.reverse(st.inbox), &(not fun.(&1))) do
      {_, [msg | rest]} -> {:done, {:ok, msg}, %{st | inbox: Enum.reverse(rest)}}
      {_, []} -> check_ended(st)
    end
  end

  defp check({:barrier, nonce, mode}, st) do
    case Enum.split_while(Enum.reverse(st.inbox), &(&1 != {:pong, nonce})) do
      {before, [_pong | rest]} ->
        inbox = if mode == :take, do: rest, else: before ++ rest
        {:done, {:ok, before}, %{st | inbox: Enum.reverse(inbox)}}

      {_, []} ->
        check_ended(st)
    end
  end

  defp check(_, st), do: check_ended(st)

  defp check_ended(%{ended: nil}), do: :wait
  defp check_ended(st), do: {:done, {:error, {:disconnected, st.ended}, seen(st)}, st}

  defp seen(st), do: st.inbox |> Enum.reverse() |> Enum.map(&Timeline.describe/1)
end
