defmodule Exnode.Lab.Timeline do
  @moduledoc """
  Everything that happened in a scenario, in one order: messages of every
  peer, disconnections, RPC calls, clock moves and log events. Peers and the
  log handler write to it directly (a public ETS table), so recording never
  waits for another process.

  Log events of processes older than the timeline are of `:other`: a node that
  an earlier test killed may still be going down. They are no errors of the
  scenario.
  """

  @max_term 200
  @levels [:emergency, :alert, :critical, :error, :warning, :notice, :info, :debug]

  defstruct [:table, :clock, :handler, :started, :older, :owner, nodes: %{}]

  @doc """
  A new timeline, attached to the VM's log events until `stop/1`. `nodes` maps
  the registered names of the nodes' supervisors to their labels.
  """
  def start(clock, nodes \\ %{}) do
    timeline = %__MODULE__{
      table: :ets.new(__MODULE__, [:ordered_set, :public, write_concurrency: true]),
      clock: clock,
      nodes: nodes,
      owner: self(),
      older: MapSet.new(Process.list()),
      handler: :"#{__MODULE__}.#{System.unique_integer([:positive])}",
      started: System.monotonic_time(:microsecond)
    }

    :ok = :logger.add_handler(timeline.handler, __MODULE__, %{config: %{timeline: timeline}})
    timeline
  end

  def stop(%__MODULE__{handler: handler}), do: :logger.remove_handler(handler)

  @doc "Records `event`, e.g. `{:sent, msg}`, under `source` (a peer or node name)."
  def add(%__MODULE__{} = timeline, source, event) do
    real = System.monotonic_time(:microsecond) - timeline.started
    row = {next_seq(), real, Exnode.Clock.now(timeline.clock), source, event}
    :ets.insert(timeline.table, row)
    :ok
  end

  @doc "The events recorded so far, `{source, event}`, in order."
  def events(%__MODULE__{table: table}),
    do: for({_, _, _, source, event} <- :ets.tab2list(table), do: {source, event})

  @doc "The log events at level error or above, but for those of `:other`."
  def errors(timeline),
    do:
      for(
        {source, {level, text}} when is_binary(text) <- events(timeline),
        source != :other,
        level in @levels and :logger.compare_levels(level, :error) != :lt,
        do: if(source == :log, do: text, else: "#{source}: #{text}")
      )

  @doc "Writes the timeline to `path`, one line per event, under `title`."
  def write(%__MODULE__{table: table}, path, title) do
    lines =
      for {_, real, now, source, event} <- :ets.tab2list(table) do
        ms = :erlang.float_to_binary(real / 1000, decimals: 3)
        [String.pad_leading(ms, 11), " ms  t=#{now}  ", label(source), "  ", line(event), ?\n]
      end

    File.write!(path, [title, "\n\n", lines])
  end

  # Logger handler callback.
  @doc false
  def log(%{level: level} = event, %{config: %{timeline: timeline}}) do
    text = :logger_formatter.format(event, %{template: [:msg], single_line: true})
    add(timeline, source(self(), timeline), {level, IO.chardata_to_string(text)})
  end

  # The handler runs in the process that logs. The test's own is older, too.
  defp source(pid, timeline) do
    if pid != timeline.owner and MapSet.member?(timeline.older, pid),
      do: :other,
      else: node_of(pid, timeline.nodes)
  end

  # Its node is the supervisor it descends from.
  defp node_of(pid, nodes) do
    case Process.info(pid, [:registered_name, :parent]) do
      [registered_name: name, parent: _] when is_map_key(nodes, name) -> nodes[name]
      [registered_name: _, parent: parent] when is_pid(parent) -> node_of(parent, nodes)
      _ -> :log
    end
  end

  defp next_seq, do: System.unique_integer([:monotonic])

  defp label(source), do: source |> to_string() |> String.pad_trailing(8)

  defp line({:sent, msg}), do: "-> " <> describe(msg)
  defp line({:received, msg}), do: "<- " <> describe(msg)
  defp line({level, text}) when is_binary(text), do: "[#{level}] #{text}"
  defp line(other), do: describe(other)

  @doc "A message or event in one short line: lists by their length, binaries in hex."
  def describe({cmd, [first | _] = items}) when is_atom(cmd),
    do: "#{cmd} (#{length(items)}) #{short(first)}"

  def describe({cmd, arg}) when is_atom(cmd), do: "#{cmd} #{short(arg)}"
  def describe(cmd) when is_atom(cmd), do: Atom.to_string(cmd)
  def describe(other), do: short(other)

  defp short(term),
    do:
      term |> printable() |> inspect(limit: 12, printable_limit: 80) |> String.slice(0, @max_term)

  # Hashes in the order every other tool prints them.
  defp printable(<<hash::binary-size(32)>>), do: Exnode.Crypto.Hash.to_hex(hash)
  defp printable(%Exnode.Codec.Header{hash: hash}), do: {:header, printable(hash)}
  defp printable(bin) when is_binary(bin) and byte_size(bin) > 80, do: {:bytes, byte_size(bin)}
  defp printable(%_{} = struct), do: struct
  defp printable(map) when is_map(map), do: Map.new(map, fn {k, v} -> {k, printable(v)} end)
  defp printable(list) when is_list(list), do: Enum.map(list, &printable/1)
  defp printable(other), do: other
end
