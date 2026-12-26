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

  Every step (`peer/2`, `deliver/2`, `tick/1`, `advance/2`, `rpc/3`) returns
  once the net has settled: nodes and peers have handled everything the step
  caused and are idle (`Exnode.Lab.Idle`). The nodes' periodic work runs only
  when a scenario says so (`tick/1`, `advance/2`). So steps never overlap,
  checks look at a finished state instead of waiting for it, and what the node
  did not do by then it does not do.

  A scenario also fails if a node logged an error or restarted one of its
  processes. On any failure the timeline (`Exnode.Lab.Timeline`) is written
  to `timeline.log` in the test's `tmp_dir`, and its path is printed.
  """
  use ExUnit.CaseTemplate

  alias Exnode.Clock
  alias Exnode.Lab.{Chain, Idle, Peer, Timeline}
  alias Exnode.Test.Node, as: TestNode

  # Only reached when something is stuck: a step's work, on a loaded machine.
  @settle_timeout 60_000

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

    clock = Clock.new(manual_ticks: true)
    if time = opts[:time], do: Clock.set(clock, time)
    Clock.advance(clock, 0)

    specs =
      for {label, spec} <- Keyword.fetch!(opts, :nodes), do: {label, TestNode.unique_name(), spec}

    timeline = Timeline.start(clock, Map.new(specs, fn {label, name, _} -> {name, label} end))
    ExUnit.Callbacks.on_exit(fn -> Timeline.stop(timeline) end)

    # Nodes and peers: what `settle/1` waits for.
    lab =
      ExUnit.Callbacks.start_supervised!(
        Supervisor.child_spec({DynamicSupervisor, strategy: :one_for_one}, id: make_ref())
      )

    shared = %{lab: lab, clock: clock, timeline: timeline}

    try do
      nodes =
        for {label, name, spec} <- specs, into: %{} do
          {label, start_node(label, name, spec, ctx.tmp_dir, shared)}
        end

      net = nodes |> Map.merge(shared) |> Map.put(:nodes, Map.values(nodes))
      settle(net)
      before = processes(nodes)
      fun.(net)
      settle(net)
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

  defp start_node(label, name, :exnode, dir, shared),
    do: start_node(label, name, {:exnode, []}, dir, shared)

  defp start_node(label, name, {:exnode, opts}, dir, shared) do
    dir = Path.join(dir, to_string(label))

    node =
      TestNode.start(
        dir,
        Keyword.merge([connect: [], listen: 0, rpc_port: 0], opts) ++
          [name: name, clock: shared.clock, under: shared.lab]
      )

    node |> Map.merge(shared) |> Map.merge(%{label: label, dir: dir, rpc_port: rpc_port(node)})
  end

  # The free port the RPC server bound.
  defp rpc_port(node) do
    {_, pid, _, _} =
      node.n.services_sup |> Supervisor.which_children() |> List.keyfind(node.n.rpc, 0)

    {:ok, {_address, port}} = ThousandIsland.listener_info(pid)
    port
  end

  @doc """
  Waits until the nodes and peers of `net` (or of a node's or peer's net) are
  idle. Every step ends with it; a scenario needs it only after acting on a
  node by other means.
  """
  def settle(%{lab: lab}) do
    with {:error, busy} <- Idle.await(lab, @settle_timeout) do
      ExUnit.Assertions.flunk(
        "still busy after #{@settle_timeout} ms:\n  " <> Enum.join(busy, "\n  ")
      )
    end

    :ok
  end

  # --- Peers -------------------------------------------------------------------

  @doc """
  Connects a scripted peer to `node`, which completes the handshake
  (`Exnode.Lab.Peer`). Options:
    * `:name`: its name in the timeline and in failures
    * `:chain`: announced (a `headers` message) and served
    * `:withhold`: blocks of the chain it never sends, asked or not
    * `:version`: fields of its version message
  """
  def peer(node, opts \\ []) do
    name = Keyword.get_lazy(opts, :name, fn -> "peer#{System.unique_integer([:positive])}" end)
    opts = Keyword.merge(opts, name: name, node: node, timeline: node.timeline)
    {:ok, pid} = DynamicSupervisor.start_child(node.lab, {Peer, opts})
    peer = %Peer{pid: pid, name: name, lab: node.lab}
    settle(peer)
    if not Peer.ready?(peer), do: fail(peer, "did not complete the handshake", Peer.take(peer))
    peer
  end

  @doc "`peer` sends `msgs` (one message or a list) to its node."
  def deliver(peer, msgs) do
    :ok = Peer.deliver(peer, msgs)
    settle(peer)
  end

  @doc """
  Asserts that the node sent `peer` a message matching `pattern` (guards and
  pins work), after the one the previous call found. Returns the message.
  """
  defmacro assert_sent(peer, pattern) do
    quote do
      Exnode.Lab.find_sent(
        unquote(peer),
        &match?(unquote(pattern), &1),
        unquote(Macro.to_string(pattern))
      )
    end
  end

  @doc false
  def find_sent(peer, fun, what) do
    case Peer.find(peer, fun) do
      {:ok, msg} -> msg
      {:error, unread} -> fail(peer, "was not sent #{what}", unread)
    end
  end

  @doc """
  Asserts that since the last `assert_sent/2` or `refute_sent/2` the node sent
  `peer` no message matching `pattern`. Fails if the connection has ended.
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
    msgs = Peer.take(peer)

    if msg = Enum.find(msgs, fun),
      do: fail(peer, "was sent #{Timeline.describe(msg)}, which matches #{what}", msgs)

    if reason = Peer.ended(peer),
      do: fail(peer, "is disconnected (#{inspect(reason)}): it is sent nothing", msgs)

    :ok
  end

  @doc "Asserts that `blocks` were each asked of and sent by one of `peers`, whichever."
  def assert_served(peers, blocks) do
    served = Enum.reduce(peers, MapSet.new(), &MapSet.union(Peer.served(&1), &2))
    missing = Enum.reject(blocks, &MapSet.member?(served, &1.header.hash))

    if missing != [],
      do:
        ExUnit.Assertions.flunk(
          "#{length(missing)} of #{length(blocks)} blocks were not served by any of " <>
            Enum.map_join(peers, ", ", & &1.name)
        )

    :ok
  end

  @doc "Asserts that the node dropped `peer`, for `reason`."
  def assert_disconnected(peer, reason) do
    case Peer.ended(peer) do
      ^reason -> :ok
      nil -> fail(peer, "is still connected", Peer.take(peer))
      other -> fail(peer, "was disconnected for #{inspect(other)}, not #{inspect(reason)}", [])
    end
  end

  defp fail(peer, what, unread) do
    ExUnit.Assertions.flunk("""
    #{peer.name} #{what}
    unread messages from the node (#{length(unread)}):
      #{unread |> Enum.take(-20) |> Enum.map_join("\n  ", &Timeline.describe/1)}
    """)
  end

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
  def tick(net) do
    Enum.each(net.nodes, &(:ok = Exnode.Node.tick(&1.name)))
    settle(net)
  end

  # --- RPC ---------------------------------------------------------------------

  @doc "Calls a JSON-RPC method over HTTP. `{:ok, result}` or `{:error, code, message}`."
  def rpc(node, method, params \\ []) do
    cookie = File.read!(Path.join([node.dir, "regtest", ".cookie"]))
    auth = {~c"authorization", ~c"Basic " ++ String.to_charlist(Base.encode64(cookie))}
    body = Jason.encode!(%{id: 1, method: method, params: params})
    url = ~c"http://127.0.0.1:#{node.rpc_port}/"

    {:ok, {_status, _headers, reply}} =
      :httpc.request(:post, {url, [auth], ~c"application/json", body}, [], [])

    result =
      case Jason.decode!(reply) do
        %{"error" => nil, "result" => result} -> {:ok, result}
        %{"error" => %{"code" => code, "message" => message}} -> {:error, code, message}
      end

    Timeline.add(node.timeline, node.label, {:rpc, {method, params, result}})
    settle(node)
    result
  end

  @doc "Like `rpc/3`, but returns the result and fails the test on an error."
  def rpc!(node, method, params \\ []) do
    case rpc(node, method, params) do
      {:ok, result} -> result
      error -> ExUnit.Assertions.flunk("#{node.label}: #{method} failed: #{inspect(error)}")
    end
  end

  @doc "Asserts that the node's best block is the tip of `chain`."
  def assert_tip(node, %Chain{} = chain) do
    want = Exnode.Crypto.Hash.to_hex(Chain.tip(chain).hash)

    if rpc!(node, "getbestblockhash") != want do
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
