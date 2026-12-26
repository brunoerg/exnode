defmodule Exnode.Lab do
  @moduledoc """
  Functional tests: whole nodes, scripted peers and a clock the test owns,
  driven and observed only through what a user or another node sees (P2P,
  RPC). The one exception is the reason a node gives for a disconnection.

      use Exnode.Lab

      scenario "a peer withholding a block is dropped", nodes: [a: :exnode] do
        chain = Chain.mine(Chain.new(), 1100)
        bad = peer(net.a, name: "bad", chain: chain, withhold: [Chain.at(chain, 1)])
        ...
        advance(net, seconds: 4)
        assert_disconnected(bad, :block_stalling)
      end

  `net` holds the nodes by name (`net.a`). Options of `scenario/3`:
    * `:nodes`: `[name: :exnode]` or `[name: {:exnode, opts}]`, with
      `opts` for `Exnode.Node`. Each node listens and serves RPC on
      free ports, and opens no connections of its own.
    * `:time`: the unix time it starts at (default: the system time). The
      clock is shared by the nodes and stands still until `advance/2` or
      the `setmocktime` RPC moves it.
    * `:allow_errors`: do not fail on logged errors (default false).

  A scenario also fails if a node logged an error or restarted one of its
  processes. On any failure the timeline (`Exnode.Lab.Timeline`) is written
  to `timeline.log` in the test's `tmp_dir`, and its path is printed.

  The nodes' own timers still run, against the standing clock: they can do
  due work early, but never make a timeout pass.
  """
  use ExUnit.CaseTemplate

  alias Exnode.Clock
  alias Exnode.Lab.{Chain, Peer, Timeline}
  alias Exnode.Test.Node, as: TestNode

  @timeout 10_000

  using do
    quote do
      @moduletag :tmp_dir
      @moduletag :capture_log
      import Exnode.Lab
      alias Exnode.Lab.Chain
    end
  end

  @doc "A test with its own network, bound to `net` in the body."
  defmacro scenario(name, opts, do: body) do
    quote do
      test unquote(name), ctx do
        Exnode.Lab.run(ctx, unquote(opts), fn var!(net) -> unquote(body) end)
      end
    end
  end

  @doc false
  def run(ctx, opts, fun) do
    {:ok, _} = Application.ensure_all_started(:inets)

    clock = Clock.new()
    if time = opts[:time], do: Clock.set(clock, time)
    Clock.advance(clock, 0)

    timeline = Timeline.start(clock)
    ExUnit.Callbacks.on_exit(fn -> Timeline.stop(timeline) end)

    try do
      nodes =
        for {name, spec} <- Keyword.fetch!(opts, :nodes), into: %{} do
          {name, start_node(name, spec, ctx.tmp_dir, clock, timeline)}
        end

      before = processes(nodes)
      fun.(Map.merge(nodes, %{clock: clock, timeline: timeline, nodes: Map.values(nodes)}))
      final_checks(nodes, before, timeline, opts)
    catch
      kind, reason ->
        path = Path.join(ctx.tmp_dir, "timeline.log")
        Timeline.write(timeline, path, title(ctx))
        IO.puts(:stderr, "\ntimeline of the failed scenario: #{path}")
        :erlang.raise(kind, reason, __STACKTRACE__)
    after
      # Before the nodes stop: they log, and the table goes with this process.
      Timeline.stop(timeline)
    end
  end

  defp title(ctx) do
    file = Path.relative_to_cwd(ctx.file)
    "#{ctx.test}\nmix test #{file}:#{ctx.line} --seed #{ExUnit.configuration()[:seed]}"
  end

  defp start_node(name, :exnode, dir, clock, timeline),
    do: start_node(name, {:exnode, []}, dir, clock, timeline)

  defp start_node(name, {:exnode, opts}, dir, clock, timeline) do
    dir = Path.join(dir, to_string(name))
    rpc_port = TestNode.free_port()

    node =
      TestNode.start(
        dir,
        Keyword.merge([connect: [], listen: 0, rpc_port: rpc_port], opts) ++ [clock: clock]
      )

    Map.merge(node, %{label: name, dir: dir, rpc_port: rpc_port, timeline: timeline})
  end

  # --- Peers -------------------------------------------------------------------

  @doc """
  Connects a scripted peer to `node` and returns once the handshake is
  complete (`Exnode.Lab.Peer`). Options:
    * `:name`: its name in the timeline and in failures
    * `:chain`: announced (a `headers` message) and served
    * `:withhold`: blocks of the chain it never sends, asked or not
    * `:version`: fields of its version message
  """
  def peer(node, opts \\ []) do
    name = Keyword.get_lazy(opts, :name, fn -> "peer#{System.unique_integer([:positive])}" end)
    opts = Keyword.merge(opts, name: name, node: node, timeline: node.timeline)
    spec = Supervisor.child_spec({Peer, opts}, id: {Peer, name})
    peer = %Peer{pid: ExUnit.Callbacks.start_supervised!(spec), name: name}
    ok!(Peer.await_ready(peer, @timeout), peer, "the handshake")
    peer
  end

  @doc "`peer` sends `msgs` (one message or a list) to its node."
  def deliver(peer, msgs), do: Peer.deliver(peer, msgs)

  @doc """
  Waits until every message `peer` sent so far was handled by its connection's
  process (ping and pong). Work that process handed on may still be running.
  The cursor of `assert_sent/3` and `refute_sent/2` stays.
  """
  def sync(peer) do
    {:ok, _} = ok!(Peer.barrier(peer, :keep, @timeout), peer, "a pong")
    :ok
  end

  @doc """
  Waits for the node to send `peer` a message matching `pattern` (guards and
  pins work), after the one the previous call found. Returns the message.
  """
  defmacro assert_sent(peer, pattern, timeout \\ 10_000) do
    quote do
      Exnode.Lab.await_sent(
        unquote(peer),
        &match?(unquote(pattern), &1),
        unquote(Macro.to_string(pattern)),
        unquote(timeout)
      )
    end
  end

  @doc false
  def await_sent(peer, fun, what, timeout) do
    {:ok, msg} = ok!(Peer.await_message(peer, fun, timeout), peer, what)
    msg
  end

  @doc """
  Asserts that since the last `assert_sent/3` or `refute_sent/2` the node sent
  `peer` no message matching `pattern`. Not a guess after a silence: the node
  answers a ping first, and messages arrive in order.
  """
  defmacro refute_sent(peer, pattern) do
    quote do
      Exnode.Lab.none_sent(
        unquote(peer),
        &match?(unquote(pattern), &1),
        unquote(Macro.to_string(pattern))
      )
    end
  end

  @doc false
  def none_sent(peer, fun, what) do
    {:ok, msgs} = ok!(Peer.barrier(peer, :take, @timeout), peer, "a pong")

    if msg = Enum.find(msgs, fun) do
      ExUnit.Assertions.flunk(
        "the node sent #{peer.name} #{Timeline.describe(msg)}, which matches #{what}"
      )
    end

    :ok
  end

  @doc """
  Waits until `blocks` were each served by one of `peers`, whichever the node
  asked, and the node has received them.
  """
  def await_served(peers, blocks) do
    ref = make_ref()
    hashes = MapSet.new(blocks, & &1.header.hash)
    for peer <- peers, do: :ok = Peer.subscribe_served(peer, hashes, ref)
    collect_served(hashes, ref, MapSet.size(hashes))
    # Sent is not received: without this the next clock step races the last block.
    Enum.each(peers, &sync/1)
  end

  defp collect_served(missing, ref, total) do
    if MapSet.size(missing) == 0 do
      :ok
    else
      receive do
        {^ref, hash} -> collect_served(MapSet.delete(missing, hash), ref, total)
      after
        @timeout ->
          ExUnit.Assertions.flunk(
            "#{MapSet.size(missing)} of #{total} blocks not served, " <>
              "and none for #{@timeout} ms"
          )
      end
    end
  end

  @doc "Waits for the node to drop `peer`, for `reason`."
  def assert_disconnected(peer, reason) do
    case Peer.await_disconnect(peer, @timeout) do
      {:ok, ^reason} ->
        :ok

      {:ok, other} ->
        ExUnit.Assertions.flunk(
          "#{peer.name} was disconnected for #{inspect(other)}, not #{inspect(reason)}"
        )

      error ->
        ok!(error, peer, "a disconnection")
    end
  end

  defp ok!({:error, why, seen}, peer, what) do
    ExUnit.Assertions.flunk("""
    #{peer.name} waited for #{what}: #{inspect(why)}
    unread messages from the node (#{length(seen)}):
      #{seen |> Enum.take(-20) |> Enum.join("\n  ")}
    """)
  end

  defp ok!(ok, _peer, _what), do: ok

  # --- Time --------------------------------------------------------------------

  @doc """
  Moves the clock `seconds:` forward one second at a time, running every
  node's periodic work at each step.
  """
  def advance(net, seconds: seconds) do
    for _ <- 1..seconds//1 do
      Clock.advance(net.clock, 1)
      Timeline.add(net.timeline, :clock, {:advance, 1})
      tick(net)
    end

    :ok
  end

  @doc "Runs every node's periodic work now, without moving the clock."
  def tick(net), do: Enum.each(net.nodes, &(:ok = Exnode.Node.tick(&1.name)))

  # --- RPC ---------------------------------------------------------------------

  @doc "Calls a JSON-RPC method over HTTP. `{:ok, result}` or `{:error, code, message}`."
  def rpc(node, method, params \\ []) do
    cookie = File.read!(Path.join([node.dir, "regtest", ".cookie"]))
    auth = {~c"authorization", ~c"Basic " ++ String.to_charlist(Base.encode64(cookie))}
    body = Jason.encode!(%{id: 1, method: method, params: params})
    url = ~c"http://127.0.0.1:#{node.rpc_port}/"

    {:ok, {_status, _headers, reply}} =
      :httpc.request(:post, {url, [auth], ~c"application/json", body}, [timeout: @timeout], [])

    result =
      case Jason.decode!(reply) do
        %{"error" => nil, "result" => result} -> {:ok, result}
        %{"error" => %{"code" => code, "message" => message}} -> {:error, code, message}
      end

    Timeline.add(node.timeline, node.label, {:rpc, {method, params, result}})
    result
  end

  @doc "Like `rpc/3`, but returns the result and fails the test on an error."
  def rpc!(node, method, params \\ []) do
    case rpc(node, method, params) do
      {:ok, result} -> result
      error -> ExUnit.Assertions.flunk("#{node.label}: #{method} failed: #{inspect(error)}")
    end
  end

  @doc "Waits until the node's best block is the tip of `chain`."
  def assert_tip(node, %Chain{} = chain) do
    want = Exnode.Crypto.Hash.to_hex(Chain.tip(chain).hash)

    # Block connection is asynchronous, and no public interface reports it: poll.
    unless Exnode.Test.Wait.until?(fn -> rpc!(node, "getbestblockhash") == want end, @timeout) do
      ExUnit.Assertions.flunk(
        "#{node.label} is at height #{rpc!(node, "getblockcount")}, " <>
          "not at the chain's tip (height #{chain.height}, #{want})"
      )
    end

    :ok
  end

  # --- Final checks ------------------------------------------------------------

  defp processes(nodes) do
    for {label, node} <- nodes,
        {part, name} <- node.n,
        pid = is_atom(name) && Process.whereis(name),
        into: %{},
        do: {{label, part}, pid}
  end

  defp final_checks(nodes, before, timeline, opts) do
    now = processes(nodes)

    case for({key, pid} <- before, now[key] != pid, do: key) do
      [] -> :ok
      changed -> ExUnit.Assertions.flunk("node processes restarted: #{inspect(changed)}")
    end

    with false <- Keyword.get(opts, :allow_errors, false),
         [_ | _] = errors <- Timeline.errors(timeline) do
      ExUnit.Assertions.flunk("errors were logged:\n  " <> Enum.join(errors, "\n  "))
    end

    :ok
  end
end
