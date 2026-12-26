defmodule Exnode.Test.Node do
  @moduledoc """
  Test helper: a whole exnode node (`Exnode.Node`) under the test's supervisor.
  """
  @doc """
  Starts a regtest node in `dir` under the test supervisor (stopped when
  the test ends). Returns `%{name: prefix, n: Exnode.Node.names(prefix),
  port: listen port or nil, clock: the node's Exnode.Clock}`.

  `opts` go to `Exnode.Node` with these defaults: `chain: :regtest`, a
  unique `name`, `connect: [{"127.0.0.1", 1}]` (manual mode with a dead
  address: no outbound peers, no DNS or fixed seeds), a 16 MiB chain-state
  minimum heap (`chain_state_min_heap`; the node's 384 MiB default, times
  the nodes of concurrent tests, would be gigabytes), no garbage collection
  probe (`gc_probe`: tracing and the system monitor are VM-wide), and
  `snapshots: false` (so per-block commits do not rotate RocksDB
  checkpoints on disk; tests exercising snapshots/restore pass
  `snapshots: true`). `listen: 0`
  binds a free port, returned as `port`. The clock is a new one unless
  given (`:clock`): `Exnode.Clock.advance/2` it, then `Exnode.Node.tick/1`
  the node's name, instead of sleeping. The child id is the name, so
  several nodes can run in one test (`stop_supervised(node.name)`).

  With `under: pid` it is started under that DynamicSupervisor instead.
  """
  def start(dir, opts \\ []) do
    {under, opts} = Keyword.pop(opts, :under)
    name = Keyword.get_lazy(opts, :name, fn -> unique_name() end)

    clock = Keyword.get_lazy(opts, :clock, &Exnode.Clock.new/0)

    opts =
      Keyword.merge(
        [
          chain: :regtest,
          datadir: dir,
          connect: [{"127.0.0.1", 1}],
          chain_state_min_heap: 2_000_000,
          gc_probe: false,
          snapshots: false
        ],
        opts
      )
      |> Keyword.merge(name: name, clock: clock)

    spec = Supervisor.child_spec({Exnode.Node, opts}, id: name)

    if under,
      do: {:ok, _} = DynamicSupervisor.start_child(under, spec),
      else: ExUnit.Callbacks.start_supervised!(spec)

    %{
      name: name,
      n: Exnode.Node.names(name),
      port: Exnode.Node.listen_port(name),
      clock: clock
    }
  end

  @doc """
  A port free right now, for listeners that cannot bind port 0 and report
  it (RPC, REST, bitcoind). Another process may take it before it is bound;
  prefer `listen: 0` for the P2P listener.
  """
  def free_port do
    {:ok, s} = :gen_tcp.listen(0, [])
    {:ok, port} = :inet.port(s)
    :gen_tcp.close(s)
    port
  end

  @doc "A fresh node name (registered-name prefix)."
  def unique_name, do: :"Exnode.TestNode#{System.unique_integer([:positive])}"

  @doc "The node's chain tip hash, display hex."
  def tip_hex(%{n: n}), do: Exnode.Crypto.Hash.to_hex(Exnode.Chain.State.tip(n.chain_state).hash)

  @doc """
  Loads `blocks` onto `node` (or its names map `n`) by registering all headers
  first so `Chain.State` connects the fixture in one batch and commits once at
  the final tip instead of taking one quiescent RocksDB snapshot per block.
  """
  def load_chain(%{n: n}, blocks), do: load_chain(n, blocks)
  def load_chain(%{headers: hs, chain_state: cs}, blocks), do: load_chain(hs, cs, blocks)

  def load_chain(hs, cs, blocks) do
    {:ok, _} = Exnode.Chain.Headers.process_headers(hs, Enum.map(blocks, & &1.header))
    for b <- blocks, do: {:ok, :connected} = Exnode.Chain.State.submit_block(cs, b)
    :ok
  end
end
