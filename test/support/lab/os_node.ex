defmodule Exnode.Lab.OsNode do
  @moduledoc """
  A node that is an OS process of its own: Core's bitcoind (`:core`) or exnode
  through its command line (`:exnode_os`). This process outlives it, so a
  scenario can kill it and start it again on the same data directory and ports
  (`Exnode.Lab.kill/1`, `Exnode.Lab.start/2`).

  What it prints goes to the timeline under the node's label. exnode runs from
  the code of the test build, so there is nothing to compile first.

  The OS process dies with the test VM, however that ends: a shell that reads
  from us kills it once we are gone.
  """
  use GenServer, restart: :temporary

  alias Exnode.Lab.Timeline
  alias Exnode.Test.Bitcoind

  @exit_timeout 60_000
  @output_lines 40

  # --- API (scenarios use the functions of Exnode.Lab) -------------------------

  @doc "`opts`: `:kind`, `:label`, `:dir`, `:port`, `:rpc_port`, `:timeline`."
  def start_link(opts), do: GenServer.start_link(__MODULE__, Map.new(opts))

  @doc """
  Starts the OS process. `opts`: `:connect` (`[{host, port}]`), `:v2`
  (default true), `:filters` (default false), `:args` (more arguments, as given).
  """
  def launch(pid, opts), do: GenServer.call(pid, {:launch, opts})

  @doc "`:running`, `{:exited, code, last output}`, or `:stopped` (by `signal/2`, or never started)."
  def status(pid), do: GenServer.call(pid, :status)

  @doc "Sends `signal` (`\"KILL\"`, `\"TERM\"`) and returns the exit code once the process is gone."
  def signal(pid, signal), do: GenServer.call(pid, {:signal, signal}, @exit_timeout)

  @doc "Runs `Exnode.CLI.<command>` with `args` to its end: `{output, exit code}`."
  def run_cli(command, args) do
    [exe | rest] = cli(command, args)
    System.cmd(exe, rest, stderr_to_stdout: true)
  end

  # --- Server ------------------------------------------------------------------

  @impl true
  def init(st) do
    Process.flag(:trap_exit, true)
    {:ok, Map.merge(st, %{os: nil, status: :stopped, output: [], waiting: nil})}
  end

  @impl true
  def handle_call({:launch, opts}, _from, %{os: nil} = st) do
    [exe | args] = command(st, opts)

    port =
      Port.open({:spawn_executable, exe}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        line: 4096,
        args: args
      ])

    {:os_pid, os_pid} = Port.info(port, :os_pid)
    os = %{port: port, pid: os_pid, guard: guard(os_pid)}
    {:reply, :ok, %{st | os: os, status: :running, output: []}}
  end

  def handle_call(:status, _from, st), do: {:reply, st.status, st}

  def handle_call({:signal, signal}, from, %{os: %{pid: os_pid}} = st) do
    kill(os_pid, signal)
    {:noreply, %{st | waiting: from}}
  end

  @impl true
  def handle_info({port, {:data, {_eol, line}}}, %{os: %{port: port}} = st) do
    if not status_line?(line), do: Timeline.add(st.timeline, st.label, {level(line), line})
    {:noreply, %{st | output: Enum.take([line | st.output], @output_lines)}}
  end

  def handle_info({port, {:exit_status, code}}, %{os: %{port: port}} = st) do
    release(st.os.guard)
    Timeline.add(st.timeline, st.label, {:exited, code})
    if st.waiting, do: GenServer.reply(st.waiting, code)

    status =
      if st.waiting,
        do: :stopped,
        else: {:exited, code, st.output |> Enum.reverse() |> Enum.join("\n")}

    {:noreply, %{st | os: nil, status: status, waiting: nil}}
  end

  # The ports' own :EXIT messages.
  def handle_info(_, st), do: {:noreply, st}

  @impl true
  def terminate(_reason, %{os: nil}), do: :ok

  def terminate(_reason, %{os: os}) do
    kill(os.pid, "KILL")

    receive do
      {port, {:exit_status, _}} when port == os.port -> release(os.guard)
    after
      5_000 -> :ok
    end
  end

  defp kill(os_pid, signal),
    do: System.cmd("kill", ["-#{signal}", "#{os_pid}"], stderr_to_stdout: true)

  # Kills `os_pid` when its input ends without a line: this VM is gone.
  defp guard(os_pid) do
    Port.open({:spawn_executable, System.find_executable("sh")},
      args: ["-c", "read -r line || kill -KILL #{os_pid}"]
    )
  end

  defp release(guard), do: Port.command(guard, "done\n")

  # --- Command lines -----------------------------------------------------------

  defp command(%{kind: :core} = st, opts) do
    [
      Bitcoind.executable(),
      "-regtest",
      "-datadir=#{st.dir}",
      "-listen=1",
      "-bind=127.0.0.1:#{st.port}",
      "-port=#{st.port}",
      "-rpcport=#{st.rpc_port}",
      "-rpcbind=127.0.0.1",
      "-rpcallowip=127.0.0.1",
      "-dnsseed=0",
      "-fixedseeds=0",
      "-discover=0",
      "-listenonion=0",
      "-natpmp=0",
      "-debug=net",
      "-debug=mempool",
      "-printtoconsole=1"
    ] ++
      case Keyword.get(opts, :connect, []) do
        [] -> ["-connect=0"]
        targets -> for {host, port} <- targets, do: "-connect=#{host}:#{port}"
      end ++
      if(Keyword.get(opts, :v2, true), do: [], else: ["-v2transport=0"]) ++
      if(opts[:filters], do: ["-blockfilterindex=1", "-peerblockfilters=1"], else: []) ++
      Keyword.get(opts, :args, [])
  end

  defp command(%{kind: :exnode_os} = st, opts) do
    cli(
      "node",
      [
        "--chain",
        "regtest",
        "--datadir",
        st.dir,
        "--listen",
        "#{st.port}",
        "--rpcport",
        "#{st.rpc_port}",
        "--status-file",
        status_file(st),
        "--status-interval",
        "200",
        # The default is sized for mainnet.
        "--chain-state-heap-mib",
        "16"
      ] ++
        case Keyword.get(opts, :connect, []) do
          [] ->
            ["--noconnect"]

          targets ->
            Enum.flat_map(targets, fn {host, port} -> ["--connect", "#{host}:#{port}"] end)
        end ++
        if(Keyword.get(opts, :v2, true), do: [], else: ["--no-v2transport"]) ++
        if(opts[:filters], do: ["--peerblockfilters"], else: []) ++
        Keyword.get(opts, :args, [])
    )
  end

  defp cli(command, args) do
    paths =
      Mix.Project.build_path()
      |> Path.join("lib/*/ebin")
      |> Path.wildcard()
      |> Enum.flat_map(&["-pa", &1])

    [System.find_executable("elixir")] ++
      paths ++ ["-e", "Exnode.CLI.#{command}(System.argv())", "--"] ++ args
  end

  @doc "Where an `:exnode_os` node writes its status (`--status-file`)."
  def status_file(%{dir: dir}), do: Path.join(dir, "status.json")

  # exnode's periodic status, which is in the status file.
  defp status_line?(line), do: line =~ ~r/^\[\d+s\] tip=/

  defp level(line), do: if(line =~ "[error]", do: :error, else: :info)
end
