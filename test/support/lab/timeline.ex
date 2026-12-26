defmodule Exnode.Lab.Timeline do
  @moduledoc """
  Everything that happened in a scenario, in one order: messages of every
  peer, disconnections, RPC calls, clock moves and log events. Peers and the
  log handler write to it directly (a public ETS table), so recording never
  waits for another process.
  """

  @max_term 200

  defstruct [:table, :clock, :handler, :started]

  @doc "A new timeline, attached to the VM's log events until `stop/1`."
  def start(clock) do
    timeline = %__MODULE__{
      table: :ets.new(__MODULE__, [:ordered_set, :public, write_concurrency: true]),
      clock: clock,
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

  @doc "The log events at level error or above."
  def errors(timeline),
    do:
      for(
        {:log, {level, text}} <- events(timeline),
        :logger.compare_levels(level, :error) != :lt,
        do: text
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
    add(timeline, :log, {level, IO.chardata_to_string(text)})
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
