defmodule Exnode.Lab.Coverage do
  @moduledoc """
  Which RPC methods and P2P messages of exnode the scenarios exercised:

      LAB_COVERAGE=1 mix test test/exnode/functional

  prints, after the tests, those that none did. A message counts when a
  scripted peer sent it to an exnode node or got it from one: what two nodes say
  to each other is not seen. That it was exercised does not say it was checked.
  """

  # What a peer handles and what it sends (`Exnode.P2P.Peer`).
  @handled ~w(version wtxidrelay sendaddrv2 verack sendheaders sendcmpct feefilter ping pong
              headers getheaders inv getdata notfound tx block cmpctblock getblocktxn blocktxn
              addr addrv2 getaddr getcfilters getcfheaders getcfcheckpt)a
  @sent (@handled ++ ~w(cfilter cfheaders cfcheckpt)a) --
          ~w(getcfilters getcfheaders getcfcheckpt)a

  @doc "Starts recording and reports after the suite, if `LAB_COVERAGE` is set."
  def start do
    if System.get_env("LAB_COVERAGE") do
      :ets.new(__MODULE__, [:set, :public, :named_table])
      ExUnit.after_suite(fn _ -> IO.puts(report()) end)
    end
  end

  @doc "Records `{:rpc, method}`, `{:to_node, command}` or `{:from_node, command}` for a node of `kind`."
  def add(:core, _item), do: :ok

  def add(_exnode, item) do
    if :ets.whereis(__MODULE__) != :undefined, do: :ets.insert(__MODULE__, {item})
    :ok
  end

  defp report do
    seen = MapSet.new(:ets.tab2list(__MODULE__), fn {item} -> item end)

    lines =
      for {title, tag, all} <- [
            {"RPC methods", :rpc, Exnode.RPC.Methods.names()},
            {"P2P messages to exnode", :to_node, @handled},
            {"P2P messages from exnode", :from_node, @sent}
          ] do
        missing = Enum.reject(all, &MapSet.member?(seen, {tag, &1}))

        "  #{title}: #{length(all) - length(missing)} of #{length(all)}" <>
          if(missing == [], do: "", else: ", without " <> Enum.join(missing, " "))
      end

    "\nExercised by functional tests:\n" <> Enum.join(lines, "\n")
  end
end
