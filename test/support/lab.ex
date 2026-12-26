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
    * `:nodes`: `[name: kind]` or `[name: {kind, opts}]`, started in that
      order. Each node listens and serves RPC on free ports, and opens no
      connections of its own but to `:connect`.
    * `:time`: the unix time it starts at (default: the system time). The
      clock is shared by the nodes and stands still until `advance/2` or
      the `setmocktime` RPC moves it.
    * `:allow_errors`: do not fail on logged errors (default false).
    * `:differs`: see `matrix/4`.

  ## Kinds of nodes

    * `:exnode`: a node in this VM.
    * `:core`: bitcoind, the pinned build. Such scenarios are tagged `:interop`.
    * `:exnode_os`: exnode as an OS process, run by its command line, for what
      only that can show (`kill/1`, `restore/1`).

  Options of any kind: `:connect`, the nodes it keeps a connection to (names of
  nodes before it, or `{host, port}`); `:v2`, whether it speaks the v2 transport
  (default true); `:filters`, whether it indexes and serves block filters
  (default false); `:start`, false to leave it to `start/2` (OS processes only).
  Then, for `:exnode`, those of `Exnode.Node`; for the others `:args`, more
  arguments of the command line.

  `matrix/4` runs one scenario with every mix of `:exnode` and `:core` in its
  roles. Where all are Core, a failure means that the scenario is wrong.

  ## Steps and time

  Every step (`peer/2`, `deliver/2`, `tick/1`, `advance/2`, `rpc/3`) returns
  once the net has settled: nodes and peers have handled everything the step
  caused and are idle (`Exnode.Lab.Idle`). The nodes' periodic work runs only
  when a scenario says so (`tick/1`, `advance/2`). So steps never overlap,
  checks look at a finished state instead of waiting for it, and what the node
  did not do by then it does not do.

  That holds with `:exnode` nodes only. Nobody can tell whether another OS
  process is done, so a net with one runs on real time, all of it: its nodes
  keep their own timers, a check waits until it holds (up to a minute), and what
  needs a finished state or the clock (`refute_sent/2`, `tick/1`, `advance/2`)
  raises.

  `await/3` is the step for both: time passes, virtual or real, until something
  holds. A scenario for any kind of node (`matrix/4`) uses it.

  A scenario also fails if a node logged an error, restarted one of its
  processes or, as an OS process, exited by itself. On any failure the timeline (`Exnode.Lab.Timeline`) is written
  to `timeline.log` in the test's `tmp_dir`, and its path is printed.
  """
  use ExUnit.CaseTemplate

  alias Exnode.Clock
  alias Exnode.Lab.{Chain, Coverage, Idle, OsNode, Peer, Timeline}
  alias Exnode.Test.Coins
  alias Exnode.Test.Node, as: TestNode

  # Only reached when something is stuck: a step's work, on a loaded machine.
  @settle_timeout 60_000
  # The same for a check in a net on real time, and for `await/3` there.
  @check_timeout 60_000
  # Virtual seconds `await/3` lets pass.
  @await_seconds 60

  using do
    quote do
      @moduletag :tmp_dir
      @moduletag :capture_log
      # Longer than the checks wait, for a failure to be theirs and leave a timeline.
      @moduletag timeout: 300_000
      import Exnode.Lab
      alias Exnode.Lab.Chain
      alias Exnode.Test.Coins
    end
  end

  @doc "A test with its own network, bound to `net` in the body."
  defmacro scenario(name, opts, do: body) do
    quote do
      @lab_opts unquote(opts)
      if Exnode.Lab.core?(@lab_opts), do: @tag(:interop)

      test unquote(name), ctx do
        Exnode.Lab.run(ctx, @lab_opts, fn var!(net) -> unquote(body) end)
      end
    end
  end

  @doc """
  A scenario for each mix of `:exnode` and `:core` nodes in `roles`:

      matrix "a tx reaches the other node", [:a, b: [connect: [:a]]] do

  runs with a/b as exnode/exnode, exnode/core, core/exnode and core/core. The
  options of a role are those of any kind of node. Options, besides those of
  `scenario/3`:
    * `:kinds`: the kinds to mix (default `[:exnode, :core]`)
    * `:differs`: a known difference of exnode from Core. In the mixes with
      exnode the scenario has to fail with a message containing this text; when
      it no longer does, the difference is gone, and so should the option be.
  """
  defmacro matrix(name, roles, opts \\ [], do: body) do
    roles =
      Enum.map(roles, fn
        {role, role_opts} -> {role, role_opts}
        role -> {role, []}
      end)

    {all_kinds, opts} = Keyword.pop(opts, :kinds, [:exnode, :core])
    {differs, opts} = Keyword.pop(opts, :differs)

    for kinds <- mixes(length(roles), all_kinds) do
      opts =
        if differs && kinds != Enum.map(kinds, fn _ -> :core end),
          do: [differs: differs] ++ opts,
          else: opts

      nodes =
        for {{role, role_opts}, kind} <- Enum.zip(roles, kinds), do: {role, {kind, role_opts}}

      quote do
        scenario(
          unquote("#{name} (#{Enum.join(kinds, "/")})"),
          unquote([nodes: nodes] ++ opts),
          do: unquote(body)
        )
      end
    end
  end

  defp mixes(0, _), do: [[]]
  defp mixes(n, all), do: for(kind <- all, rest <- mixes(n - 1, all), do: [kind | rest])

  @doc false
  def core?(opts), do: Enum.any?(opts[:nodes], fn {_, spec} -> elem(kind(spec), 0) == :core end)

  defp kind({kind, opts}), do: {kind, opts}
  defp kind(kind), do: {kind, []}

  @doc false
  def run(ctx, opts, fun) do
    case Keyword.pop(opts, :differs) do
      {nil, opts} -> run_net(ctx, opts, fun)
      {text, opts} -> run_differing(ctx, opts, fun, text)
    end
  end

  defp run_differing(ctx, opts, fun, text) do
    failure =
      try do
        run_net(ctx, Keyword.put(opts, :quiet, true), fun)
        nil
      rescue
        error in ExUnit.AssertionError -> error
      end

    cond do
      failure == nil ->
        ExUnit.Assertions.flunk("passes now: the known difference from Core is gone")

      String.contains?(Exception.message(failure), text) ->
        :ok

      true ->
        raise failure
    end
  end

  defp run_net(ctx, opts, fun) do
    {:ok, _} = Application.ensure_all_started(:inets)

    specs =
      for {label, spec} <- Keyword.fetch!(opts, :nodes) do
        {kind, node_opts} = kind(spec)
        {label, TestNode.unique_name(), kind, node_opts}
      end

    real_time = Enum.any?(specs, fn {_, _, kind, _} -> kind != :exnode end)
    clock = Clock.new(manual_ticks: not real_time)

    if not real_time do
      if time = opts[:time], do: Clock.set(clock, time)
      Clock.advance(clock, 0)
    else
      if opts[:time], do: raise(ArgumentError, "a net with OS processes runs on real time")
    end

    timeline = Timeline.start(clock, Map.new(specs, fn {label, name, _, _} -> {name, label} end))
    ExUnit.Callbacks.on_exit(fn -> Timeline.stop(timeline) end)

    # Nodes and peers: what `settle/1` waits for.
    id = make_ref()

    lab =
      ExUnit.Callbacks.start_supervised!(
        Supervisor.child_spec({DynamicSupervisor, strategy: :one_for_one}, id: id)
      )

    shared = %{lab: lab, clock: clock, timeline: timeline, real_time: real_time}

    try do
      nodes =
        Enum.reduce(specs, %{}, fn {label, name, kind, node_opts}, nodes ->
          node = Map.merge(shared, %{label: label, name: name, kind: kind, nodes: nodes})
          node = Map.put(node, :dir, Path.join(ctx.tmp_dir, to_string(label)))
          Map.put(nodes, label, start_node(node, node_opts))
        end)

      net = nodes |> Map.merge(shared) |> Map.put(:nodes, Map.values(nodes))
      settle(net)
      Process.put({__MODULE__, lab}, processes(nodes))
      fun.(net)
      settle(net)
      final_checks(nodes, Process.get({__MODULE__, lab}), timeline, opts)
    catch
      kind, reason ->
        path = Path.join(ctx.tmp_dir, "timeline.log")
        Timeline.write(timeline, path, title(ctx))

        if not Keyword.get(opts, :quiet, false),
          do: IO.puts(:stderr, "\ntimeline of the failed scenario: #{path}")

        :erlang.raise(kind, reason, __STACKTRACE__)
    after
      # Before the nodes stop: they log, and the table goes with this process.
      Timeline.stop(timeline)
      # Now and not with the test, which may have many nets (Exnode.Lab.Random).
      ExUnit.Callbacks.stop_supervised(id)
    end
  end

  defp title(ctx) do
    file = Path.relative_to_cwd(ctx.file)
    "#{ctx.test}\nmix test #{file}:#{ctx.line} --seed #{ExUnit.configuration()[:seed]}"
  end

  defp start_node(%{kind: :exnode} = node, opts) do
    node = Map.put(node, :opts, opts)
    {v2, opts} = Keyword.pop(opts, :v2, true)
    {connect, opts} = Keyword.pop(opts, :connect, [])
    {filters, opts} = Keyword.pop(opts, :filters, false)
    filters = [block_filter_index: filters, peer_block_filters: filters]

    started =
      TestNode.start(
        node.dir,
        Keyword.merge([listen: 0, rpc_port: 0, v2_transport: v2] ++ filters, opts) ++
          [
            connect: targets(node, connect),
            name: node.name,
            clock: node.clock,
            under: node.lab
          ]
      )

    node |> Map.merge(started) |> Map.put(:rpc_port, rpc_port(started))
  end

  defp start_node(%{kind: kind} = node, opts) when kind in [:core, :exnode_os] do
    {start, opts} = Keyword.pop(opts, :start, true)
    node = Map.merge(node, %{port: TestNode.free_port(), rpc_port: TestNode.free_port()})
    File.mkdir_p!(node.dir)

    args = Map.take(node, [:kind, :label, :dir, :port, :rpc_port, :timeline])
    {:ok, os} = DynamicSupervisor.start_child(node.lab, {OsNode, Map.to_list(args)})
    node = Map.merge(node, %{os: os, opts: opts})
    if start, do: start(node)
    node
  end

  defp targets(node, connect) do
    Enum.map(connect, fn
      label when is_atom(label) -> {"127.0.0.1", Map.fetch!(node.nodes, label).port}
      target -> target
    end)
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
  node by other means. In a net on real time it does nothing.
  """
  def settle(%{real_time: true}), do: :ok

  def settle(%{lab: lab}) do
    with {:error, busy} <- Idle.await(lab, @settle_timeout) do
      ExUnit.Assertions.flunk(
        "still busy after #{@settle_timeout} ms:\n  " <> Enum.join(busy, "\n  ")
      )
    end

    :ok
  end

  # A check: once, or in a net on real time until it holds.
  defp check(%{real_time: false}, fun), do: fun.()
  defp check(%{real_time: true}, fun), do: retry(fun, now_ms() + @check_timeout)

  defp retry(fun, deadline) do
    fun.()
  rescue
    error in ExUnit.AssertionError ->
      if now_ms() > deadline, do: reraise(error, __STACKTRACE__)
      Process.sleep(50)
      retry(fun, deadline)
  end

  defp now_ms, do: System.monotonic_time(:millisecond)

  defp virtual_time!(%{real_time: false}, _what), do: :ok

  defp virtual_time!(%{real_time: true}, what),
    do:
      raise(
        ArgumentError,
        "#{what} needs a net of :exnode nodes only: this one runs on real time"
      )

  @doc """
  Lets time pass until `fun` returns a truthy value, and returns that. Fails,
  naming `what`, after a minute of the net's time.
  """
  def await(net, what, fun), do: await(net, what, fun, @await_seconds, now_ms() + @check_timeout)

  defp await(net, what, fun, seconds, deadline) do
    cond do
      result = fun.() ->
        result

      if(net.real_time, do: now_ms() > deadline, else: seconds == 0) ->
        ExUnit.Assertions.flunk("waited a minute in vain: #{what}")

      net.real_time ->
        Process.sleep(50)
        await(net, what, fun, seconds, deadline)

      true ->
        advance(net, seconds: 1)
        await(net, what, fun, seconds - 1, deadline)
    end
  end

  @doc """
  Stops a node in order and starts it again on the same data. Returns the net
  with the new node, which listens elsewhere: the old `net` is of no use then.
  """
  def restart(net, label) do
    net = restart_node(net, label, net[label])
    settle(net)
    net
  end

  defp restart_node(net, label, %{kind: :exnode} = node) do
    :ok = DynamicSupervisor.terminate_child(net.lab, Process.whereis(node.name))
    new = start_node(node, node.opts)
    # The restart is meant: the final check is not to take it for a crash.
    known = Process.get({__MODULE__, net.lab})
    Process.put({__MODULE__, net.lab}, Map.merge(known, processes(%{label => new})))
    others = Enum.reject(net.nodes, &(&1.label == label))
    %{net | label => new, nodes: others ++ [new]}
  end

  defp restart_node(net, label, node) do
    code = stop(node)
    if code != 0, do: ExUnit.Assertions.flunk("#{label} exited with #{code}")
    start(node)
    net
  end

  # --- Nodes that are OS processes ---------------------------------------------

  @doc """
  Starts `node` (again), on the same data and ports, and returns once it serves
  RPC. `opts` replace those it was declared with. Fails if it exits instead.
  """
  def start(node, opts \\ []) do
    with {:exited, code, output} <- try_start(node, opts),
         do: ExUnit.Assertions.flunk("#{node.label} exited with #{code}:\n#{output}")
  end

  @doc "Like `start/2`, but returns `{:exited, code, last output}` if it exits instead."
  def try_start(node, opts \\ []) do
    opts = node.opts |> Keyword.merge(opts) |> Keyword.update(:connect, [], &targets(node, &1))
    if node.kind == :exnode_os, do: File.rm(OsNode.status_file(node))
    :ok = OsNode.launch(node.os, opts)
    await_rpc(node, now_ms() + @check_timeout)
  end

  defp await_rpc(node, deadline) do
    with :running <- OsNode.status(node.os) do
      cond do
        match?({:ok, _}, request(node, "getblockcount", [])) ->
          :ok

        now_ms() > deadline ->
          ExUnit.Assertions.flunk("#{node.label} does not serve RPC")

        true ->
          Process.sleep(20)
          await_rpc(node, deadline)
      end
    end
  end

  @doc "Kills `node` (SIGKILL): it gets to finish nothing."
  def kill(node), do: OsNode.signal(node.os, "KILL")

  @doc "Asks `node` to stop (SIGTERM). Returns its exit code once it has."
  def stop(node), do: OsNode.signal(node.os, "TERM")

  @doc "Runs `exnode.restore` on the data of a killed `:exnode_os` node; its output."
  def restore(%{kind: :exnode_os} = node) do
    case OsNode.run_cli("restore", ["--chain", "regtest", "--datadir", node.dir]) do
      {output, 0} -> output
      {output, code} -> ExUnit.Assertions.flunk("restore exited with #{code}:\n#{output}")
    end
  end

  @doc "The last status an `:exnode_os` node wrote (`--status-file`), nil before the first."
  def status(%{kind: :exnode_os} = node) do
    case File.read(OsNode.status_file(node)) do
      {:ok, json} -> Jason.decode!(json)
      {:error, :enoent} -> nil
    end
  end

  # --- Peers -------------------------------------------------------------------

  @doc """
  Connects a scripted peer to `node`, which completes the handshake
  (`Exnode.Lab.Peer`). Options:
    * `:name`: its name in the timeline and in failures
    * `:chain`: announced (a `headers` message) and served
    * `:txs`: served when asked for by txid
    * `:withhold`: blocks of the chain it never sends, asked or not
    * `:version`: fields of its version message
    * `:features`: messages it sends between version and verack
    * `:refused`: true if the node must not let it in
  """
  def peer(node, opts \\ []) do
    name = Keyword.get_lazy(opts, :name, fn -> "peer#{System.unique_integer([:positive])}" end)
    opts = Keyword.merge(opts, name: name, node: node, timeline: node.timeline)
    {:ok, pid} = DynamicSupervisor.start_child(node.lab, {Peer, opts})
    peer = %Peer{pid: pid, name: name, lab: node.lab, real_time: node.real_time}
    settle(peer)
    if opts[:refused], do: assert_disconnected(peer), else: assert_ready(peer)
    peer
  end

  defp assert_ready(peer) do
    check(peer, fn ->
      if not Peer.ready?(peer), do: fail(peer, "did not complete the handshake", [])
    end)
  end

  @doc """
  `from` opens a connection to `to` (the `addconnection` RPC), by the v2
  transport unless `v2: false`. Unlike one of the option `:connect` it is not
  opened again when it ends.
  """
  def connect(from, to, opts \\ []) do
    v2 = Keyword.get(opts, :v2, true)
    rpc!(from, "addconnection", ["127.0.0.1:#{to.port}", "outbound-full-relay", v2])
    :ok
  end

  @doc "`peer` now has `chain`, and announces the blocks that are new to it."
  def announce(peer, %Chain{} = chain) do
    :ok = Peer.announce(peer, chain)
    settle(peer)
  end

  @doc "`from` ends its connection to `to` (the `disconnectnode` RPC)."
  def disconnect(from, to) do
    rpc!(from, "disconnectnode", ["127.0.0.1:#{to.port}"])
    :ok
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
    check(peer, fn ->
      case Peer.find(peer, fun) do
        {:ok, msg} -> msg
        {:error, unread} -> fail(peer, "was not sent #{what}", unread)
      end
    end)
  end

  @doc "Like `assert_sent/2`, but lets time pass (`await/3`) until the node sends it."
  defmacro await_sent(net, peer, pattern) do
    quote do
      Exnode.Lab.await(
        unquote(net),
        "a message to #{unquote(peer).name}: " <> unquote(Macro.to_string(pattern)),
        fn ->
          with {:ok, msg} <- Peer.find(unquote(peer), &match?(unquote(pattern), &1)),
               do: msg,
               else: (_ -> nil)
        end
      )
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
    virtual_time!(peer, "refute_sent/2")
    msgs = Peer.take(peer)

    if msg = Enum.find(msgs, fun),
      do: fail(peer, "was sent #{Timeline.describe(msg)}, which matches #{what}", msgs)

    if reason = Peer.ended(peer),
      do: fail(peer, "is disconnected (#{inspect(reason)}): it is sent nothing", msgs)

    :ok
  end

  @doc "Asserts that `blocks` were each asked of and sent by one of `peers`, whichever."
  def assert_served(peers, blocks), do: check(hd(peers), fn -> served(peers, blocks) end)

  defp served(peers, blocks) do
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

  @doc "Asserts that the node dropped `peer`, for `reason` if given (known of `:exnode` nodes only)."
  def assert_disconnected(peer, reason \\ :any) do
    check(peer, fn ->
      case Peer.ended(peer) do
        nil -> fail(peer, "is still connected", [])
        ended when reason in [:any, ended] -> :ok
        ended -> fail(peer, "was disconnected for #{inspect(ended)}, not #{inspect(reason)}", [])
      end
    end)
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
    virtual_time!(net, "advance/2")

    for _ <- 1..seconds//1 do
      Clock.advance(net.clock, 1)
      Timeline.add(net.timeline, :clock, {:advance, 1})
      tick(net)
    end

    :ok
  end

  @doc "Runs every node's periodic work now, without moving the clock."
  def tick(net) do
    virtual_time!(net, "tick/1")
    Enum.each(net.nodes, &(:ok = Exnode.Node.tick(&1.name)))
    settle(net)
  end

  # --- RPC ---------------------------------------------------------------------

  @doc "Calls a JSON-RPC method over HTTP. `{:ok, result}` or `{:error, code, message}`."
  def rpc(node, method, params \\ []) do
    result = request(node, method, params)

    with {:down, reason} <- result,
         do: ExUnit.Assertions.flunk("#{node.label}: no answer to #{method}: #{inspect(reason)}")

    Timeline.add(node.timeline, node.label, {:rpc, {method, params, result}})
    Coverage.add(node.kind, {:rpc, method})
    settle(node)
    result
  end

  # {:down, reason}: not (yet) serving RPC.
  defp request(node, method, params) do
    # Of both, exnode and Core.
    cookie = Path.join([node.dir, "regtest", ".cookie"])
    body = Jason.encode!(%{id: 1, method: method, params: params})
    url = ~c"http://127.0.0.1:#{node.rpc_port}/"

    with {:ok, cookie} <- File.read(cookie),
         headers = [
           {~c"authorization", ~c"Basic " ++ String.to_charlist(Base.encode64(cookie))}
           # A restarted node does not know the connections of its last run.
           | if(node.real_time, do: [{~c"connection", ~c"close"}], else: [])
         ],
         {:ok, {{_, status, _}, _, reply}} when status != 401 <-
           :httpc.request(:post, {url, headers, ~c"application/json", body}, [], []) do
      case Jason.decode!(reply) do
        %{"error" => %{"code" => code, "message" => message}} -> {:error, code, message}
        %{"result" => result} -> {:ok, result}
      end
    else
      {:ok, {{_, 401, _}, _, _}} -> {:down, :unauthorized}
      {:error, reason} -> {:down, reason}
    end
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
    check(node, fn ->
      if not tip?(node, chain) do
        ExUnit.Assertions.flunk(
          "#{node.label} is at height #{rpc!(node, "getblockcount")}, " <>
            "not at the chain's tip (height #{chain.height}, #{hex(Chain.tip(chain).hash)})"
        )
      end
    end)

    :ok
  end

  @doc "Whether the node's best block is the tip of `chain`."
  def tip?(node, %Chain{} = chain),
    do: rpc!(node, "getbestblockhash") == hex(Chain.tip(chain).hash)

  @doc "Whether the node's mempool holds these `txs` and no others."
  def mempool?(node, txs),
    do: Enum.sort(rpc!(node, "getrawmempool")) == txs |> Enum.map(&hex(&1.txid)) |> Enum.sort()

  @doc "`await/3` for every node of `nodes` to be at the tip of `chain`."
  def await_tip(net, nodes, chain) do
    await(net, "#{labels(nodes)} at height #{chain.height}", fn ->
      Enum.all?(nodes, &tip?(&1, chain))
    end)
  end

  @doc "`await/3` for the mempool of every node of `nodes` to hold these `txs` and no others."
  def await_mempool(net, nodes, txs) do
    await(net, "#{labels(nodes)} with #{length(txs)} given txs in the mempool", fn ->
      Enum.all?(nodes, &mempool?(&1, txs))
    end)
  end

  defp labels(nodes), do: Enum.map_join(nodes, ", ", & &1.label)

  @doc "Submits `tx` to the node (`sendrawtransaction`), which must accept it."
  def send_tx(node, tx), do: rpc!(node, "sendrawtransaction", [raw_hex(tx)])

  @doc "A tx as RPC takes it."
  def raw_hex(tx), do: tx |> Coins.raw() |> Coins.hex()

  defp hex(hash), do: Exnode.Crypto.Hash.to_hex(hash)

  # --- Final checks ------------------------------------------------------------

  defp processes(nodes) do
    for {label, %{n: names}} <- nodes,
        {part, name} <- names,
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

    for {label, %{os: os}} <- nodes, {:exited, code, output} <- [OsNode.status(os)] do
      ExUnit.Assertions.flunk("#{label} exited with #{code}:\n#{output}")
    end

    with false <- Keyword.get(opts, :allow_errors, false),
         [_ | _] = errors <- Timeline.errors(timeline) do
      ExUnit.Assertions.flunk("errors were logged:\n  " <> Enum.join(errors, "\n  "))
    end

    :ok
  end
end
