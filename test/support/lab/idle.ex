defmodule Exnode.Lab.Idle do
  @moduledoc """
  Waits until the processes under a supervisor have nothing left to do.

  They are idle when every one of them waits with an empty mailbox, and every
  byte sent on their TCP connections was read at the other end. A process
  waiting for one elsewhere in the VM (the code server loading a module, the
  file server) looks the same, so no other process may be running either; and
  one that is exiting still has signals to send.

  One look at them does not show that, since they are not looked at in the same
  instant: A may get a message right after it was looked at. So two looks in a
  row must find the same: the same processes, none of which ran in between (by
  their reductions), and the same byte counts. Then all were idle at the moment
  between the two.

  Not seen: timers that have not fired (a clock with manual ticks leaves only
  timeouts), and connections to other OS processes, which never count as idle.
  As the whole VM has to be quiet, tests using this cannot be async.
  """

  @doc "Returns once everything under `root` (a pid) is idle; `{:error, busy}` after `timeout` ms."
  def await(root, timeout) do
    deadline = System.monotonic_time(:millisecond) + timeout
    await(root, deadline, nil)
  end

  defp await(root, deadline, last) do
    case look(root) do
      {[], ^last} ->
        :ok

      {[], seen} ->
        # The second look, at once. Different again: something is running.
        if last != nil, do: Process.sleep(1)
        next(root, deadline, seen, ["processes keep running"])

      {busy, _} ->
        Process.sleep(1)
        next(root, deadline, nil, busy)
    end
  end

  defp next(root, deadline, seen, busy) do
    if System.monotonic_time(:millisecond) > deadline,
      do: {:error, busy},
      else: await(root, deadline, seen)
  end

  # {descriptions of what is busy, everything that changes when something runs}
  defp look(root) do
    infos =
      for pid <- Process.list(), pid != self() do
        {pid, Process.info(pid, [:status, :message_queue_len, :reductions, :parent])}
      end

    members = descendants(root, infos)

    case for {pid, info} <- infos, not idle?(info, pid in members), do: describe(pid, info) do
      [] ->
        {busy, counters} = sockets(members)
        {busy, {Enum.map(infos, fn {pid, info} -> {pid, info[:reductions]} end), counters}}

      busy ->
        {busy, nil}
    end
  end

  # Listed but without info: exiting.
  defp idle?(nil, _member?), do: false
  # Elsewhere a message may stay unread for good: one nobody waits for.
  defp idle?(info, member?),
    do: info[:status] == :waiting and (not member? or info[:message_queue_len] == 0)

  @doc "The processes started by `root`, by those it started, and so on, with `root`."
  def members(root) do
    descendants(root, for(pid <- Process.list(), do: {pid, Process.info(pid, [:parent])}))
  end

  defp descendants(root, infos) do
    children = Enum.group_by(infos, fn {_, info} -> info[:parent] end, fn {pid, _} -> pid end)
    descend([root], children, MapSet.new())
  end

  defp descend([], _children, acc), do: acc

  defp descend([pid | rest], children, acc),
    do: descend(Map.get(children, pid, []) ++ rest, children, MapSet.put(acc, pid))

  # Every connection of `pids`: both ends are in this VM.
  defp sockets(pids) do
    all =
      for port <- Port.list(), {:name, ~c"tcp_inet"} <- [Port.info(port, :name)], into: %{} do
        {ends(port), port}
      end

    results =
      for {{local, remote} = ends, port} <- all,
          {:connected, owner} <- [Port.info(port, :connected)],
          MapSet.member?(pids, owner),
          :listen not in Map.get(:inet.info(port), :states, []) do
        other = remote && all[{remote, local}]
        {ends, stat(port), other && stat(other)}
      end

    {for({ends, a, b} <- results, not balanced?(a, b), do: describe(ends, a, b)),
     Enum.sort(results)}
  end

  defp ends(port) do
    with {:ok, local} <- :inet.sockname(port),
         {:ok, remote} <- :inet.peername(port) do
      {local, remote}
    else
      # Connecting, closing or listening.
      _ -> {port, nil}
    end
  end

  defp stat(port) do
    case :inet.getstat(port, [:send_oct, :recv_oct, :send_pend]) do
      {:ok, stat} -> Map.new(stat)
      _closed -> nil
    end
  end

  defp balanced?(%{send_pend: 0} = a, %{send_pend: 0} = b),
    do: a.send_oct == b.recv_oct and b.send_oct == a.recv_oct

  defp balanced?(_, _), do: false

  defp describe(pid, nil), do: "#{inspect(pid)} is exiting"

  defp describe(pid, info) do
    details = Process.info(pid, [:registered_name, :initial_call, :current_stacktrace])

    "#{inspect(pid)} #{inspect(info[:status])}, #{info[:message_queue_len]} messages: " <>
      inspect(details, limit: 12)
  end

  defp describe({local, remote}, a, b),
    do: "connection #{inspect(local)} to #{inspect(remote)}: #{inspect(a)}, #{inspect(b)}"
end
