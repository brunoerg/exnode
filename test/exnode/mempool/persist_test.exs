defmodule Exnode.Mempool.PersistTest do
  @moduledoc """
  When the mempool is written and loaded: after an orderly stop only, and never
  over a file that was not loaded to its end. Whole nodes:
  functional/mempool_persist_test.
  """
  use ExUnit.Case, async: true
  import ExUnit.CaptureLog

  alias Exnode.ChainParams
  alias Exnode.Chain.{Headers, State}
  alias Exnode.Lab.Chain
  alias Exnode.Mempool
  alias Exnode.Mempool.{Dump, Loader, Pool}
  alias Exnode.Store.KV
  alias Exnode.Test.Coins

  @moduletag :tmp_dir
  @moduletag :capture_log
  @p ChainParams.get(:regtest)
  @now 1_800_000_000

  setup %{tmp_dir: dir} do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    name = :"mp_#{System.unique_integer([:positive])}"
    hot = Path.join(dir, "hot")
    {:ok, cs} = State.start_link(params: @p, headers: hs, kv: kv, hot: hot, mempool: name)
    chain = Chain.mine(Chain.new(), 110)
    for h <- 1..110, do: {:ok, :connected} = State.submit_block(cs, Chain.at(chain, h))

    path = Path.join(dir, "mempool.dat")

    opts = [
      name: name,
      chain_state: cs,
      headers: hs,
      params: @p,
      clock: fn -> @now end,
      persist: %{path: path, dirty: :atomics.new(1, [])}
    ]

    parent = Coins.spend([Chain.coin(chain, 1)], 1_000)
    child = Coins.spend([Coins.coin(parent)], 1_000)
    other = Coins.spend([Chain.coin(chain, 2)], 1_000)
    %{opts: opts, path: path, parent: parent, child: child, other: other}
  end

  defp start(opts, id \\ :mempool),
    do: start_supervised!(Supervisor.child_spec({Mempool, opts}, id: id, restart: :temporary))

  defp load(mempool) do
    {:ok, pid} = Loader.start_link(mempool: mempool, clock: fn -> @now end)
    ref = Process.monitor(pid)
    assert_receive {:DOWN, ^ref, _, _, reason} when reason in [:normal, :noproc], 5_000
  end

  defp txids(mempool), do: mempool |> Mempool.txids() |> Enum.sort()
  defp ids(txs), do: txs |> Enum.map(& &1.txid) |> Enum.sort()

  defp saved(path) do
    {:ok, txs, unbroadcast} = Dump.read(path, 64, [], &(&2 ++ &1))
    {txs, unbroadcast}
  end

  test "an orderly stop writes it, the next start loads it", c do
    mp = start(c.opts)
    assert Mempool.stats(mp).loaded == false
    load(mp)
    assert Mempool.stats(mp).loaded
    {:ok, _} = Mempool.accept(mp, c.parent, unbroadcast: true)
    {:ok, _} = Mempool.accept(mp, c.child, time: @now - 500)
    stop_supervised!(:mempool)

    assert {[{parent, @now}, {child, time}], [unbroadcast]} = saved(c.path)
    assert {parent, child, time} == {c.parent, c.child, @now - 500}
    assert unbroadcast == c.parent.txid

    mp = start(Keyword.put(c.opts, :listeners, [self()]))
    assert txids(mp) == []
    load(mp)
    assert txids(mp) == ids([c.parent, c.child])
    assert Mempool.entry(mp, c.child.txid).time == @now - 500
    assert Mempool.unbroadcast_txids(mp) == [c.parent.txid]
    # Nobody is told of a loaded tx; of others they are.
    refute_received {:mempool_accepted, _, _, _}
    {:ok, _} = Mempool.accept(mp, c.other)
    assert_received {:mempool_accepted, _, _, _}
  end

  test "stopped before it was loaded, it leaves the file", c do
    {:ok, _} = Dump.write(c.path, [{c.parent, @now}, {c.child, @now}], [])
    old = File.read!(c.path)

    # Not begun.
    mp = start(c.opts)
    {:ok, _} = Mempool.accept(mp, c.other)
    stop_supervised!(:mempool)
    assert File.read!(c.path) == old

    # In the middle: the loader is shut down first, as in a node that stops.
    mp = start(c.opts)
    test = self()

    loader =
      spawn(fn ->
        send(test, Mempool.begin_load(mp))
        Process.sleep(:infinity)
      end)

    assert_receive {:ok, _, _}
    assert Mempool.dump_contents(mp) == :loading
    Process.exit(loader, :shutdown)
    assert Mempool.stats(mp).loaded == false
    stop_supervised!(:mempool)
    assert File.read!(c.path) == old

    mp = start(c.opts)
    load(mp)
    assert txids(mp) == ids([c.parent, c.child])
  end

  test "after a crash it starts empty, and is written again at the next stop", c do
    {:ok, _} = Dump.write(c.path, [{c.parent, @now}], [])
    mp = start(c.opts)
    load(mp)
    ref = Process.monitor(mp)
    Process.exit(mp, :kill)
    assert_receive {:DOWN, ^ref, _, _, :killed}

    mp = start(c.opts, :second)
    assert Mempool.stats(mp).loaded
    load(mp)
    assert txids(mp) == []
    {:ok, _} = Mempool.accept(mp, c.other)
    stop_supervised!(:second)
    assert {[{tx, _}], []} = saved(c.path)
    assert tx == c.other
  end

  test "a loader that crashes does not keep the mempool from being written", c do
    mp = start(c.opts)
    test = self()
    spawn(fn -> send(test, Mempool.begin_load(mp)) && exit(:crash) end)
    assert_receive {:ok, _, _}
    {:ok, _} = Mempool.accept(mp, c.other)
    assert Mempool.stats(mp).loaded
  end

  test "without the option nothing is written", c do
    mp = start(Keyword.delete(c.opts, :persist))
    assert Mempool.stats(mp).loaded
    assert Mempool.begin_load(mp) == :none
    {:ok, _} = Mempool.accept(mp, c.other)
    stop_supervised!(:mempool)
    refute File.exists?(c.path)
  end

  test "expired and invalid txs are left out, a damaged file is read as far as it goes", c do
    gone = Coins.spend([{<<1::256>>, 0, 10_000}], 1_000)
    expired = @now - 336 * 3600
    txs = [{c.other, expired}, {gone, @now}, {c.parent, expired + 1}, {c.child, @now}]
    {:ok, bytes} = Dump.write(c.path, txs, [gone.txid])
    mp = start(c.opts)
    load(mp)
    assert txids(mp) == ids([c.parent, c.child])
    assert Mempool.unbroadcast_count(mp) == 0
    stop_supervised!(:mempool)

    {:ok, _} = Dump.write(c.path, txs, [])
    File.write!(c.path, binary_part(File.read!(c.path), 0, bytes - 100))
    mp = start(c.opts)
    assert capture_log(fn -> load(mp) end) =~ "could not read all of"
    assert txids(mp) == ids([c.parent])
    assert Mempool.stats(mp).loaded
  end

  # Answers `replies` to one tx after the other.
  defmodule Busy do
    use GenServer
    def init(st), do: {:ok, st}

    def handle_call(:begin_load, _, st), do: {:reply, {:ok, st.path, 1_000}, st}
    def handle_call({:has, _, _}, _, st), do: {:reply, false, st}
    def handle_call({:end_load, _}, _, st), do: {:reply, :ok, st}

    def handle_call({:accept_async, tx, to, tag, _}, _, %{replies: [reply | rest]} = st) do
      send(st.test, {:tried, tx.txid})
      st = %{st | replies: rest}

      case reply do
        {:now, reason} ->
          {:reply, {:error, %{reason: reason}}, st}

        reply ->
          send(to, {tag, if(reply == :ok, do: {:ok, %{}}, else: {:error, %{reason: reply}})})
          {:reply, :ok, st}
      end
    end
  end

  test "what is no verdict is tried again, with the txs that depend on it", c do
    {:ok, _} = Dump.write(c.path, for(tx <- [c.other, c.parent, c.child], do: {tx, @now}), [])
    missing = "bad-txns-inputs-missingorspent"
    replies = [:ok, "tip-changed", missing, {:now, "mempool busy"}, missing, :ok, :ok]
    mp = start_supervised!(busy(%{path: c.path, replies: replies, test: self()}))
    load(mp)
    [o, p, ch] = for tx <- [c.other, c.parent, c.child], do: tx.txid
    for id <- [o, p, ch, p, ch, p, ch], do: assert_received({:tried, ^id})
    refute_received {:tried, _}
  end

  defp busy(st), do: %{id: Busy, start: {GenServer, :start_link, [Busy, st]}}

  test "a parent that came after its children is still written first", c do
    entry = fn tx ->
      %Pool.Entry{tx: tx, txid: tx.txid, wtxid: tx.wtxid, fee: 1, vsize: 1, weight: 4, time: 0}
    end

    pool = Enum.reduce([c.child, c.other, c.parent], Pool.new(), &Pool.add(&2, entry.(&1)))

    assert pool |> Pool.parents_first() |> Enum.map(& &1.txid) ==
             Enum.map([c.parent, c.child, c.other], & &1.txid)
  end
end
