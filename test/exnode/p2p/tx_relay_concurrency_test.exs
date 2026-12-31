defmodule Exnode.P2P.TxRelayConcurrencyTest do
  @moduledoc """
  Concurrency, backpressure, and monitor-hygiene tests for the async
  `TxRelay` ↔ `Mempool` ↔ `Peer` boundary (Plan 02).
  """
  use Exnode.NodeCase

  alias Exnode.ChainParams
  alias Exnode.Chain.{Headers, State}
  alias Exnode.Codec.Tx
  alias Exnode.Mempool
  alias Exnode.P2P.{HighBandwidth, SyncState, TxRelay}
  alias Exnode.Store.KV
  alias Exnode.Test.BlockBuilder, as: BB

  @p ChainParams.get(:regtest)
  @spk <<0, 32>> <> :crypto.hash(:sha256, <<0x51>>)

  defp spend({txid, vout, value}, fee \\ 2_000) do
    ins = [
      %Tx.In{
        prev_hash: txid,
        prev_index: vout,
        script_sig: <<>>,
        sequence: 0xFFFFFFFD,
        witness: [<<0x51>>]
      }
    ]

    outs = [%Tx.Out{value: value - fee, script_pubkey: @spk}]
    BB.finalize(%Tx{version: 2, inputs: ins, outputs: outs, locktime: 0})
  end

  defp setup_chain_with_coins(dir, n_coins) do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    cs_name = :"cs_#{System.unique_integer([:positive])}"
    mp_name = :"mp_#{System.unique_integer([:positive])}"

    {:ok, cs} =
      State.start_link(
        name: cs_name,
        params: @p,
        headers: hs,
        kv: kv,
        hot: Path.join(dir, "hot"),
        mempool: mp_name
      )

    total = 100 + n_coins

    {blocks, _} =
      Enum.map_reduce(1..total, @p.genesis.header, fn h, prev ->
        b =
          BB.build(
            prev,
            [BB.coinbase_with(h, 50 * 100_000_000, outputs: [{50 * 100_000_000, @spk}])],
            time: System.os_time(:second) - (total - h) * 60
          )

        {b, b.header}
      end)

    for b <- blocks, do: {:ok, :connected} = State.submit_block(cs, b)
    coins = for b <- Enum.take(blocks, n_coins), do: {hd(b.txs).txid, 0, 50 * 100_000_000}

    %{
      kv: kv,
      hs: hs,
      cs: cs_name,
      mp_name: mp_name,
      tip: List.last(blocks).header.hash,
      coins: coins
    }
  end

  test "TxRelay serves inv/lookup while multiple peers verify slow txs concurrently", %{
    tmp_dir: dir
  } do
    env = setup_chain_with_coins(dir, 4)
    test_pid = self()

    # Barrier verify function: notifies test_pid and waits for :go before returning :ok.
    verify = fn _raw, _spent, _flags ->
      send(test_pid, {:verifying, self()})
      receive do: (:go -> :ok)
    end

    {:ok, mp} =
      Mempool.start_link(
        name: env.mp_name,
        chain_state: env.cs,
        headers: env.hs,
        params: @p,
        verify: verify
      )

    {:ok, relay} = TxRelay.start_link(mempool: mp, async_mempool: true, tick_ms: nil)

    p1 = spawn_link(fn -> Process.sleep(:infinity) end)
    p2 = spawn_link(fn -> Process.sleep(:infinity) end)
    p3 = spawn_link(fn -> Process.sleep(:infinity) end)

    info = %{wtxid_relay: true, preferred: false, relay_txs: true, inbound: true}
    for p <- [p1, p2, p3], do: TxRelay.connected(relay, p, info)
    wait_until(fn -> map_size(:sys.get_state(relay).peers) == 3 end)

    tx1 = spend(Enum.at(env.coins, 0))
    tx2 = spend(Enum.at(env.coins, 1))
    ref1 = make_ref()
    ref2 = make_ref()

    TxRelay.submit_tx(relay, p1, ref1, tx1)
    TxRelay.submit_tx(relay, p2, ref2, tx2)

    # Both script verification tasks start concurrently without blocking TxRelay.
    assert_receive {:verifying, w1}, 2_000
    assert_receive {:verifying, w2}, 2_000
    assert w1 != w2

    # Meanwhile TxRelay immediately serves inv and lookup calls from p3.
    {inv_us, :ok} =
      :timer.tc(fn ->
        TxRelay.inv(relay, p3, [%{type: :wtx, hash: :crypto.strong_rand_bytes(32)}])
      end)

    {lookup_us, {[], _}} =
      :timer.tc(fn ->
        TxRelay.lookup(relay, [%{type: :wtx, hash: :crypto.strong_rand_bytes(32)}])
      end)

    assert inv_us < 200_000
    assert lookup_us < 200_000

    # Release both verifications and confirm both txs land in the mempool.
    send(w1, :go)
    send(w2, :go)

    wait_until(fn -> Mempool.has?(mp, tx1.txid) and Mempool.has?(mp, tx2.txid) end)
  end

  test "Peer pauses socket reads at max_tx_in_flight and resumes on :tx_done", %{tmp_dir: dir} do
    env = setup_chain_with_coins(dir, 6)
    test_pid = self()

    verify = fn _raw, _spent, _flags ->
      send(test_pid, {:verifying, self()})
      receive do: (:go -> :ok)
    end

    {:ok, mp} =
      Mempool.start_link(
        name: env.mp_name,
        chain_state: env.cs,
        headers: env.hs,
        params: @p,
        verify: verify
      )

    {:ok, relay} = TxRelay.start_link(mempool: mp, async_mempool: true, tick_ms: nil)
    {:ok, sync} = SyncState.start_link([])
    {:ok, peer_sup} = DynamicSupervisor.start_link(strategy: :one_for_one)

    node = %{
      params: @p,
      headers: env.hs,
      chain_state: env.cs,
      tx_relay: relay,
      sync: sync,
      peer_sup: peer_sup,
      max_tx_in_flight: 2
    }

    {peer_pid, sock} =
      FakePeer.connect_from(node,
        node: %{tx_relay: relay, max_tx_in_flight: 2},
        version: %{relay: true}
      )

    FakePeer.recv(sock, ["verack"], 1)
    wait_until(fn -> Map.has_key?(:sys.get_state(relay).peers, peer_pid) end)

    tx1 = spend(Enum.at(env.coins, 0))
    tx2 = spend(Enum.at(env.coins, 1))
    tx3 = spend(Enum.at(env.coins, 2))

    # Send 3 txs; cap is 2, so peer enters {:ready, :paused} after 2 and holds tx3 unread.
    :ok = FakePeer.send_msgs(sock, [{:tx, tx1.raw}, {:tx, tx2.raw}, {:tx, tx3.raw}])

    assert_receive {:verifying, w1}, 2_000
    assert_receive {:verifying, w2}, 2_000
    refute_receive {:verifying, _}, 150

    {state, data} = :sys.get_state(peer_pid)
    assert state == {:ready, :paused}
    assert MapSet.size(data.proto.tx_in_flight_refs) == 2

    # Releasing w1 sends {:tx_done, ref} -> peer resumes and submits tx3.
    send(w1, :go)
    assert_receive {:verifying, w3}, 2_000

    # Release remaining verifications -> peer returns to {:ready, :active} with 0 in flight.
    send(w2, :go)
    send(w3, :go)

    wait_until(fn ->
      {st, d} = :sys.get_state(peer_pid)
      st == {:ready, :active} and MapSet.size(d.proto.tx_in_flight_refs) == 0
    end)

    assert Mempool.has?(mp, tx1.txid)
    assert Mempool.has?(mp, tx2.txid)
    assert Mempool.has?(mp, tx3.txid)
  end

  test "Peer resumes socket reads on :tx_relay_resync when paused at max_tx_in_flight", %{
    tmp_dir: dir
  } do
    env = setup_chain_with_coins(dir, 4)
    test_pid = self()

    verify = fn _raw, _spent, _flags ->
      send(test_pid, {:verifying, self()})
      receive do: (:go -> :ok)
    end

    {:ok, mp} =
      Mempool.start_link(
        name: env.mp_name,
        chain_state: env.cs,
        headers: env.hs,
        params: @p,
        verify: verify
      )

    {:ok, relay} = TxRelay.start_link(mempool: mp, async_mempool: true, tick_ms: nil)
    {:ok, sync} = SyncState.start_link([])
    {:ok, peer_sup} = DynamicSupervisor.start_link(strategy: :one_for_one)

    node = %{
      params: @p,
      headers: env.hs,
      chain_state: env.cs,
      tx_relay: relay,
      sync: sync,
      peer_sup: peer_sup,
      max_tx_in_flight: 1
    }

    {peer_pid, sock} =
      FakePeer.connect_from(node,
        node: %{tx_relay: relay, max_tx_in_flight: 1},
        version: %{relay: true}
      )

    FakePeer.recv(sock, ["verack"], 1)
    wait_until(fn -> Map.has_key?(:sys.get_state(relay).peers, peer_pid) end)

    tx1 = spend(Enum.at(env.coins, 0))
    :ok = FakePeer.send_msgs(sock, [{:tx, tx1.raw}])
    assert_receive {:verifying, w1}, 2_000

    wait_until(fn ->
      {st, d} = :sys.get_state(peer_pid)
      st == {:ready, :paused} and MapSet.size(d.proto.tx_in_flight_refs) == 1
    end)

    # Simulate TxRelay restarting and sending :tx_relay_resync while Peer is paused.
    send(peer_pid, :tx_relay_resync)

    wait_until(fn ->
      {st, d} = :sys.get_state(peer_pid)
      st == {:ready, :active} and MapSet.size(d.proto.tx_in_flight_refs) == 0
    end)

    # Socket must be rearmed (active: :once) and answer a ping immediately.
    :ok = FakePeer.send_msgs(sock, [{:ping, 999}])
    assert [{"pong", <<999::little-64>>}] = FakePeer.recv(sock, ["pong"], 1)

    # Submit a second tx so 1 tx is in flight, then release the stale w1 from
    # before :tx_relay_resync: its stale {:tx_done, old_ref} must be ignored.
    tx2 = spend(Enum.at(env.coins, 1))
    :ok = FakePeer.send_msgs(sock, [{:tx, tx2.raw}])
    assert_receive {:verifying, w2}, 2_000

    wait_until(fn ->
      {st, d} = :sys.get_state(peer_pid)
      st == {:ready, :paused} and MapSet.size(d.proto.tx_in_flight_refs) == 1
    end)

    send(w1, :go)
    wait_until(fn -> Mempool.has?(mp, tx1.txid) end)

    # Peer must still be paused with 1 tx in flight for tx2 until w2 finishes.
    {st_after_stale, d_after_stale} = :sys.get_state(peer_pid)
    assert st_after_stale == {:ready, :paused}
    assert MapSet.size(d_after_stale.proto.tx_in_flight_refs) == 1

    send(w2, :go)

    wait_until(fn ->
      {st, d} = :sys.get_state(peer_pid)
      st == {:ready, :active} and MapSet.size(d.proto.tx_in_flight_refs) == 0
    end)
  end

  test "async orphan reconsideration does not re-insert an orphan after announcer disconnects", %{
    tmp_dir: dir
  } do
    env = setup_chain_with_coins(dir, 4)
    test_pid = self()

    verify = fn _raw, _spent, _flags ->
      send(test_pid, {:verifying, self()})
      receive do: (:go -> :ok)
    end

    {:ok, mp} =
      Mempool.start_link(
        name: env.mp_name,
        chain_state: env.cs,
        headers: env.hs,
        params: @p,
        verify: verify
      )

    {:ok, relay} = TxRelay.start_link(mempool: mp, async_mempool: true, tick_ms: nil)

    p1 = spawn(fn -> Process.sleep(:infinity) end)
    info = %{wtxid_relay: true, preferred: false, relay_txs: true, inbound: true}
    TxRelay.connected(relay, p1, info)
    wait_until(fn -> Map.has_key?(:sys.get_state(relay).peers, p1) end)

    parent = spend(Enum.at(env.coins, 0))
    missing_parent = spend(Enum.at(env.coins, 1))
    # Orphan depends on both `parent` and `missing_parent`, so accepting `parent`
    # triggers reconsideration which will still fail with :missing_inputs.
    orphan =
      BB.finalize(%Tx{
        version: 2,
        inputs: [
          %Tx.In{
            prev_hash: parent.txid,
            prev_index: 0,
            script_sig: <<>>,
            sequence: 0xFFFFFFFD,
            witness: [<<0x51>>]
          },
          %Tx.In{
            prev_hash: missing_parent.txid,
            prev_index: 0,
            script_sig: <<>>,
            sequence: 0xFFFFFFFD,
            witness: [<<0x51>>]
          }
        ],
        outputs: [%Tx.Out{value: 49 * 100_000_000, script_pubkey: @spk}],
        locktime: 0
      })

    # Submit orphan first: fails missing_inputs synchronously (no script check).
    TxRelay.submit_tx(relay, p1, make_ref(), orphan)
    wait_until(fn -> orphan.wtxid in TxRelay.orphans(relay) end)

    # Now submit parent, let it finish, and immediately disconnect p1 so any
    # late reconsideration verdict must not resurrect p1's orphan.
    TxRelay.submit_tx(relay, p1, make_ref(), parent)
    assert_receive {:verifying, w_parent}, 2_000
    send(w_parent, :go)
    wait_until(fn -> Mempool.has?(mp, parent.txid) end)

    Process.exit(p1, :kill)
    wait_until(fn -> not Map.has_key?(:sys.get_state(relay).peers, p1) end)
    # Give any in-flight orphan verdict time to settle.
    _ = :sys.get_state(relay)
    assert TxRelay.orphans(relay) == []
  end

  test "monitor idempotency: duplicate SyncState, TxRelay, HighBandwidth registrations keep 1 monitor" do
    {:ok, sync} = SyncState.start_link([])
    {:ok, hb} = HighBandwidth.start_link([])
    {:ok, mp} = Agent.start_link(fn -> :ok end)
    {:ok, relay} = TxRelay.start_link(mempool: mp, tick_ms: nil)

    p = spawn_link(fn -> Process.sleep(:infinity) end)

    assert SyncState.try_start(sync, p, true, false)
    assert SyncState.try_protect(sync, p)
    refute SyncState.try_start(sync, p, true, true)

    info = %{wtxid_relay: true, preferred: false, relay_txs: true, inbound: true}
    TxRelay.connected(relay, p, info)
    TxRelay.connected(relay, p, info)
    TxRelay.connected(relay, p, info)
    _ = :sys.get_state(relay)

    HighBandwidth.select(hb, p, false)
    HighBandwidth.select(hb, p, false)
    _ = :sys.get_state(hb)

    {:monitored_by, monitors} = Process.info(p, :monitored_by)
    assert Enum.count(monitors, &(&1 == sync)) == 1
    assert Enum.count(monitors, &(&1 == relay)) == 1
    assert Enum.count(monitors, &(&1 == hb)) == 1
  end

  test "TxRelay does not cache transient tip-changed 1p1c package failures as reconsiderable" do
    defmodule TipChangedPkgMempool do
      use GenServer

      def start_link(test_pid), do: GenServer.start_link(__MODULE__, test_pid)
      def init(test_pid), do: {:ok, test_pid}

      def handle_call({:has, _, _}, _from, tp), do: {:reply, false, tp}
      def handle_call({:has_many, _, _}, _from, tp), do: {:reply, MapSet.new(), tp}

      def handle_call({:accept_async, _tx, reply_to, tag, _args}, _from, tp) do
        send(
          reply_to,
          {tag, {:error, %{result: :reconsiderable, reason: "min relay fee not met"}}}
        )

        {:reply, :ok, tp}
      end

      def handle_cast({:submit_package_async, _txs, reply_to, tag}, tp) do
        send(tp, :pkg_submitted)
        send(reply_to, {tag, %{state: {:reconsiderable, "tip-changed", ""}, txs: %{}}})
        {:noreply, tp}
      end
    end

    {:ok, mp} = TipChangedPkgMempool.start_link(self())
    {:ok, relay} = TxRelay.start_link(mempool: mp, async_mempool: true, tick_ms: nil)
    peer = spawn_link(fn -> Process.sleep(:infinity) end)
    info = %{wtxid_relay: true, preferred: false, relay_txs: true, inbound: true}
    TxRelay.connected(relay, peer, info)
    wait_until(fn -> Map.has_key?(:sys.get_state(relay).peers, peer) end)

    parent = spend({<<1::256>>, 0, 50_000})
    child = spend({parent.txid, 0, 48_000})

    # Seed child as an orphan announced by `peer`.
    :sys.replace_state(relay, fn st ->
      orph =
        Exnode.P2P.TxRelay.Orphanage.store(
          Exnode.P2P.TxRelay.Orphanage.from_state(st),
          child,
          peer
        )

      Exnode.P2P.TxRelay.Orphanage.into_state(orph, st)
    end)

    # First submission of parent triggers 1p1c package -> transient "tip-changed".
    TxRelay.submit_tx(relay, peer, make_ref(), parent)
    assert_receive :pkg_submitted, 1_000
    _ = :sys.get_state(relay)

    # Because "tip-changed" is transient, the package hash must NOT be cached
    # in `reconsiderable`, so a retry still submits the 1p1c package.
    TxRelay.submit_tx(relay, peer, make_ref(), parent)
    assert_receive :pkg_submitted, 1_000
  end

  # Regression: a tx a peer sent was forgotten when the mempool gave no verdict
  # on it ("tip-changed": a block connected while its scripts ran; "mempool
  # busy"), though the peer had done nothing wrong and would not send it again.
  describe "a relayed tx the mempool gave no verdict on" do
    defmodule NoVerdictMempool do
      use GenServer

      # `mode`: :accept, :tip_changed (async), :busy (sync), :crashed (async)
      # or :low_fee (async; its 1p1c package then gets "tip-changed" until
      # the mode is :accept).
      def start_link({test_pid, mode}), do: GenServer.start_link(__MODULE__, {test_pid, mode})
      def init({tp, mode}), do: {:ok, %{tp: tp, mode: mode}}
      def mode(pid, mode), do: GenServer.call(pid, {:mode, mode})

      def handle_call({:mode, mode}, _from, st), do: {:reply, :ok, %{st | mode: mode}}
      def handle_call({:has, _, _}, _from, st), do: {:reply, false, st}
      def handle_call({:has_many, _, _}, _from, st), do: {:reply, MapSet.new(), st}
      def handle_call({:extract_best, _, _}, _from, st), do: {:reply, {[], []}, st}

      def handle_call({:accept_async, tx, reply_to, tag, _args}, _from, st) do
        send(st.tp, {:accept, tx.txid, st.mode})

        case st.mode do
          :busy ->
            {:reply, {:error, no_verdict("mempool busy")}, st}

          mode ->
            result =
              case mode do
                :accept -> {:ok, %{txid: tx.txid}}
                :tip_changed -> {:error, no_verdict("tip-changed")}
                :crashed -> {:error, no_verdict("script-check-crashed")}
                :low_fee -> {:error, no_verdict("min relay fee not met")}
              end

            send(reply_to, {tag, result})
            {:reply, :ok, st}
        end
      end

      def handle_cast({:submit_package_async, txs, reply_to, tag}, st) do
        state = if st.mode == :accept, do: :ok, else: {:reconsiderable, "tip-changed", ""}
        send(st.tp, {:package, Enum.map(txs, & &1.txid), state})
        send(reply_to, {tag, %{state: state, txs: %{}}})
        {:noreply, st}
      end

      defp no_verdict(reason), do: %{result: :reconsiderable, reason: reason}
    end

    setup ctx do
      {:ok, mp} = NoVerdictMempool.start_link({self(), ctx.mode})
      {:ok, relay} = TxRelay.start_link(mempool: mp, async_mempool: true, tick_ms: nil)
      # The test process is the peer: it gets :tx_done and :novel_tx.
      connect(relay, self())
      {:ok, mp: mp, relay: relay, tx: spend({<<1::256>>, 0, 50_000})}
    end

    defp connect(relay, peer) do
      info = %{wtxid_relay: true, preferred: false, relay_txs: true, inbound: true}
      TxRelay.connected(relay, peer, info)
      _ = :sys.get_state(relay)
    end

    # The mempool's verdicts reach the relay before the state is read: both
    # processes have handled everything sent to them so far.
    defp settle(mp, relay) do
      for _ <- 1..2, do: {:sys.get_state(relay), :sys.get_state(mp)}
      :sys.get_state(relay)
    end

    defp pass(mp, relay) do
      Exnode.Clock.tick([relay])
      settle(mp, relay)
    end

    @tag mode: :tip_changed
    test "is accepted once the mempool has applied the block, without a tick", ctx do
      %{mp: mp, relay: relay, tx: %{txid: txid} = tx} = ctx
      ref = make_ref()
      TxRelay.submit_tx(relay, self(), ref, tx)
      assert_receive {:accept, ^txid, :tip_changed}, 1_000
      settle(mp, relay)
      # The peer's credit is held: it cannot queue more than its cap.
      refute_received {:tx_done, ^ref}

      NoVerdictMempool.mode(mp, :accept)
      send(relay, {:mempool_block, :connected, [], <<1::256>>})

      assert_receive {:accept, ^txid, :accept}, 1_000
      assert_receive :novel_tx, 1_000
      assert_receive {:tx_done, ^ref}, 1_000
      # Once accepted it is not tried again.
      pass(mp, relay)
      refute_received {:accept, ^txid, _}
    end

    @tag mode: :tip_changed
    test "is not submitted again when the block confirmed it", ctx do
      %{mp: mp, relay: relay, tx: %{txid: txid} = tx} = ctx
      ref = make_ref()
      TxRelay.submit_tx(relay, self(), ref, tx)
      assert_receive {:accept, ^txid, :tip_changed}, 1_000
      settle(mp, relay)

      block_tx = %{txid: tx.txid, wtxid: tx.wtxid, prevouts: []}
      send(relay, {:mempool_block, :connected, [block_tx], <<1::256>>})
      assert_receive {:tx_done, ^ref}, 1_000
      refute_received {:accept, ^txid, _}
    end

    @tag mode: :busy
    test "waits for a busy mempool in order, one call a pass", ctx do
      %{mp: mp, relay: relay} = ctx
      txs = for i <- 1..3, do: spend({<<2::256>>, i, 50_000})
      txids = Enum.map(txs, & &1.txid)
      for tx <- txs, do: TxRelay.submit_tx(relay, self(), make_ref(), tx)
      for txid <- txids, do: assert_receive({:accept, ^txid, :busy}, 1_000)
      settle(mp, relay)

      # A full mempool is asked about the first one only.
      first = hd(txids)

      for _ <- 1..2 do
        pass(mp, relay)
        assert_received {:accept, ^first, :busy}
        refute_received {:accept, _, _}
      end

      refute_received {:tx_done, _}

      NoVerdictMempool.mode(mp, :accept)
      pass(mp, relay)
      assert for(_ <- txs, do: assert_receive({:accept, _, :accept}, 1_000) |> elem(1)) == txids
      for _ <- txs, do: assert_receive({:tx_done, _}, 1_000)
    end

    for mode <- [:tip_changed, :busy] do
      @tag mode: mode
      test "is given up after a bounded number of passes, releasing the peer (#{mode})", ctx do
        %{mp: mp, relay: relay, mode: mode} = ctx
        refs = for _ <- 1..2, do: make_ref()

        for {ref, i} <- Enum.with_index(refs),
            do: TxRelay.submit_tx(relay, self(), ref, spend({<<3::256>>, i, 50_000}))

        settle(mp, relay)
        for _ <- 1..19, do: pass(mp, relay)
        refute_received {:tx_done, _}
        pass(mp, relay)
        for ref <- refs, do: assert_receive({:tx_done, ^ref}, 1_000)

        flush_accepts()
        pass(mp, relay)
        refute_received {:accept, _, ^mode}
      end
    end

    @tag mode: :busy
    test "is dropped when its peer disconnects", %{mp: mp, relay: relay, tx: tx} do
      peer = spawn(fn -> Process.sleep(:infinity) end)
      connect(relay, peer)
      TxRelay.submit_tx(relay, peer, make_ref(), tx)
      settle(mp, relay)
      flush_accepts()

      Process.exit(peer, :kill)
      wait_until(fn -> not Map.has_key?(:sys.get_state(relay).peers, peer) end)
      pass(mp, relay)
      refute_received {:accept, _, _}
    end

    @tag mode: :crashed
    test "is not tried again when its script check crashed", ctx do
      %{mp: mp, relay: relay, tx: tx} = ctx
      ref = make_ref()
      TxRelay.submit_tx(relay, self(), ref, tx)
      assert_receive {:tx_done, ^ref}, 1_000
      flush_accepts()
      pass(mp, relay)
      refute_received {:accept, _, _}
    end

    @tag mode: :low_fee
    test "is tried again with its child when the 1p1c package got none", ctx do
      %{mp: mp, relay: relay, tx: parent} = ctx
      child = spend({parent.txid, 0, 48_000})

      :sys.replace_state(relay, fn st ->
        alias Exnode.P2P.TxRelay.Orphanage

        Orphanage.from_state(st)
        |> Orphanage.store(child, self_peer(st))
        |> Orphanage.into_state(st)
      end)

      ref = make_ref()
      TxRelay.submit_tx(relay, self(), ref, parent)
      txids = [parent.txid, child.txid]
      assert_receive {:package, ^txids, {:reconsiderable, _, _}}, 1_000
      settle(mp, relay)
      refute_received {:tx_done, ^ref}

      NoVerdictMempool.mode(mp, :accept)
      pass(mp, relay)
      assert_receive {:package, ^txids, :ok}, 1_000
      assert_receive {:tx_done, ^ref}, 1_000
      assert TxRelay.orphans(relay) == []
    end

    defp self_peer(st), do: st.peers |> Map.keys() |> hd()

    defp flush_accepts do
      receive do
        {:accept, _, _} -> flush_accepts()
      after
        0 -> :ok
      end
    end
  end

  test "orphan_work_step stops and yields on transient Mempool busy without looping the work queue" do
    defmodule BusyOrphanMempool do
      use GenServer

      def start_link(test_pid),
        do: GenServer.start_link(__MODULE__, %{tp: test_pid, busy: true, calls: 0})

      def init(st), do: {:ok, st}

      def set_busy(pid, busy), do: GenServer.call(pid, {:set_busy, busy})
      def calls(pid), do: GenServer.call(pid, :calls)

      def handle_call({:set_busy, busy}, _from, st), do: {:reply, :ok, %{st | busy: busy}}
      def handle_call(:calls, _from, st), do: {:reply, st.calls, st}
      def handle_call({:has, _, _}, _from, st), do: {:reply, false, st}
      def handle_call({:has_many, _, _}, _from, st), do: {:reply, MapSet.new(), st}
      def handle_call({:extract_best, _, _}, _from, st), do: {:reply, {[], []}, st}

      def handle_call({:accept_async, tx, reply_to, tag, _args}, _from, st) do
        st = %{st | calls: st.calls + 1}

        if st.busy do
          {:reply, {:error, %{result: :reconsiderable, reason: "mempool busy"}}, st}
        else
          send(st.tp, {:accepted_orphan, tx.txid})
          send(reply_to, {tag, {:ok, %{txid: tx.txid}}})
          {:reply, :ok, st}
        end
      end
    end

    {:ok, mp} = BusyOrphanMempool.start_link(self())
    {:ok, relay} = TxRelay.start_link(mempool: mp, async_mempool: true, tick_ms: nil)

    peers = for _ <- 1..4, do: spawn_link(fn -> Process.sleep(:infinity) end)
    info = %{wtxid_relay: true, preferred: false, relay_txs: true, inbound: true}

    for p <- peers, do: TxRelay.connected(relay, p, info)
    wait_until(fn -> map_size(:sys.get_state(relay).peers) == 4 end)

    parent_txid = <<9::256>>

    orphans =
      for {p, i} <- Enum.with_index(peers) do
        o = spend({parent_txid, i, 50_000})

        :sys.replace_state(relay, fn st ->
          orph =
            Exnode.P2P.TxRelay.Orphanage.store(
              Exnode.P2P.TxRelay.Orphanage.from_state(st),
              o,
              p
            )

          Exnode.P2P.TxRelay.Orphanage.into_state(orph, st)
        end)

        o
      end

    # Enqueue all 4 orphans (across 4 peers) by announcing their parent confirmed.
    send(
      relay,
      {:mempool_block, :connected, [%{txid: parent_txid, wtxid: parent_txid, prevouts: []}],
       <<1::256>>}
    )

    # The block makes the relay send itself :orphan_work, which can land behind
    # the first of these calls but not behind the second.
    _ = :sys.get_state(relay)
    st = :sys.get_state(relay)

    # Mempool is busy: TxRelay must stop after the first busy rejection rather
    # than tight-looping all 4 peers, and must keep all 4 orphans queued.
    assert BusyOrphanMempool.calls(mp) == 1
    refute st.orphan_work_scheduled
    assert MapSet.size(st.orphan_work_set) == 4
    assert length(TxRelay.orphans(relay)) == 4

    # Once Mempool is no longer busy, triggering a verdict/tick resumes and
    # drains all 4 orphans.
    BusyOrphanMempool.set_busy(mp, false)
    send(relay, :orphan_work)

    for o <- orphans do
      txid = o.txid
      assert_receive {:accepted_orphan, ^txid}, 1_000
    end

    wait_until(fn -> TxRelay.orphans(relay) == [] end)
  end

  test "2-parent async orphan is reconsidered and accepted when 2nd parent arrives while in flight" do
    defmodule TwoParentOrphanMempool do
      use GenServer

      def start_link(test_pid),
        do: GenServer.start_link(__MODULE__, %{tp: test_pid, accepted: MapSet.new(), held: nil})

      def init(st), do: {:ok, st}

      def release_held(pid, result), do: GenServer.call(pid, {:release_held, result})

      def handle_call({:release_held, result}, _from, %{held: {reply_to, tag}} = st) do
        send(reply_to, {tag, result})
        {:reply, :ok, %{st | held: nil}}
      end

      def handle_call({:has, h, _}, _from, st),
        do: {:reply, MapSet.member?(st.accepted, h), st}

      def handle_call({:has_many, hs, _}, _from, st),
        do: {:reply, hs |> Enum.filter(&MapSet.member?(st.accepted, &1)) |> MapSet.new(), st}

      def handle_call({:extract_best, _, _}, _from, st), do: {:reply, {[], []}, st}

      def handle_call({:accept_async, tx, reply_to, tag, _args}, _from, st) do
        missing? = Enum.any?(tx.inputs, &(not MapSet.member?(st.accepted, &1.prev_hash)))

        cond do
          # Hold the first attempt on the 2-parent orphan while P2 is still missing.
          length(tx.inputs) == 2 and missing? and st.held == nil ->
            send(st.tp, {:orphan_in_flight, tx.wtxid})
            {:reply, :ok, %{st | held: {reply_to, tag}}}

          missing? ->
            send(
              reply_to,
              {tag,
               {:error, %{result: :missing_inputs, reason: "bad-txns-inputs-missingorspent"}}}
            )

            {:reply, :ok, st}

          true ->
            send(st.tp, {:tx_accepted, tx.txid})
            send(reply_to, {tag, {:ok, %{txid: tx.txid}}})
            {:reply, :ok, %{st | accepted: MapSet.put(st.accepted, tx.txid)}}
        end
      end
    end

    {:ok, mp} = TwoParentOrphanMempool.start_link(self())
    {:ok, relay} = TxRelay.start_link(mempool: mp, async_mempool: true, tick_ms: nil)
    peer = spawn_link(fn -> Process.sleep(:infinity) end)
    info = %{wtxid_relay: true, preferred: false, relay_txs: true, inbound: true}
    TxRelay.connected(relay, peer, info)
    wait_until(fn -> Map.has_key?(:sys.get_state(relay).peers, peer) end)

    p1_txid = <<11::256>>
    p2_txid = <<12::256>>

    orphan =
      BB.finalize(%Tx{
        version: 2,
        inputs: [
          %Tx.In{
            prev_hash: p1_txid,
            prev_index: 0,
            script_sig: <<>>,
            sequence: 0xFFFFFFFD,
            witness: [<<0x51>>]
          },
          %Tx.In{
            prev_hash: p2_txid,
            prev_index: 0,
            script_sig: <<>>,
            sequence: 0xFFFFFFFD,
            witness: [<<0x51>>]
          }
        ],
        outputs: [%Tx.Out{value: 49_000, script_pubkey: @spk}],
        locktime: 0
      })

    :sys.replace_state(relay, fn st ->
      orph =
        Exnode.P2P.TxRelay.Orphanage.store(
          Exnode.P2P.TxRelay.Orphanage.from_state(st),
          orphan,
          peer
        )

      Exnode.P2P.TxRelay.Orphanage.into_state(orph, st)
    end)

    # Parent 1 confirms -> triggers async reconsideration of orphan (held in flight).
    :sys.replace_state(mp, fn st -> %{st | accepted: MapSet.put(st.accepted, p1_txid)} end)

    send(
      relay,
      {:mempool_block, :connected, [%{txid: p1_txid, wtxid: p1_txid, prevouts: []}], <<21::256>>}
    )

    orphan_w = orphan.wtxid
    assert_receive {:orphan_in_flight, ^orphan_w}, 1_000

    # While orphan is still in flight, Parent 2 confirms.
    :sys.replace_state(mp, fn st -> %{st | accepted: MapSet.put(st.accepted, p2_txid)} end)

    send(
      relay,
      {:mempool_block, :connected, [%{txid: p2_txid, wtxid: p2_txid, prevouts: []}], <<22::256>>}
    )

    _ = :sys.get_state(relay)

    # Release the stale :missing_inputs verdict from the first in-flight check.
    TwoParentOrphanMempool.release_held(
      mp,
      {:error, %{result: :missing_inputs, reason: "bad-txns-inputs-missingorspent"}}
    )

    # Orphan must NOT be stranded: it is reconsidered again and accepted.
    orphan_txid = orphan.txid
    assert_receive {:tx_accepted, ^orphan_txid}, 1_000
    wait_until(fn -> TxRelay.orphans(relay) == [] end)
  end

  test "block conflict while async orphan is in flight erases orphan without resurrection" do
    defmodule ConflictOrphanMempool do
      use GenServer

      def start_link(test_pid), do: GenServer.start_link(__MODULE__, %{tp: test_pid, held: nil})
      def init(st), do: {:ok, st}

      def release_held(pid, result), do: GenServer.call(pid, {:release_held, result})

      def handle_call({:release_held, result}, _from, %{held: {reply_to, tag}} = st) do
        send(reply_to, {tag, result})
        {:reply, :ok, %{st | held: nil}}
      end

      def handle_call({:has, _, _}, _from, st), do: {:reply, false, st}
      def handle_call({:has_many, _, _}, _from, st), do: {:reply, MapSet.new(), st}
      def handle_call({:extract_best, _, _}, _from, st), do: {:reply, {[], []}, st}

      def handle_call({:accept_async, tx, reply_to, tag, _args}, _from, st) do
        send(st.tp, {:orphan_in_flight, tx.wtxid})
        {:reply, :ok, %{st | held: {reply_to, tag}}}
      end
    end

    {:ok, mp} = ConflictOrphanMempool.start_link(self())
    {:ok, relay} = TxRelay.start_link(mempool: mp, async_mempool: true, tick_ms: nil)
    peer = spawn_link(fn -> Process.sleep(:infinity) end)
    info = %{wtxid_relay: true, preferred: false, relay_txs: true, inbound: true}
    TxRelay.connected(relay, peer, info)
    wait_until(fn -> Map.has_key?(:sys.get_state(relay).peers, peer) end)

    parent_txid = <<31::256>>
    conflict_prevout = {<<32::256>>, 0}

    orphan =
      BB.finalize(%Tx{
        version: 2,
        inputs: [
          %Tx.In{
            prev_hash: parent_txid,
            prev_index: 0,
            script_sig: <<>>,
            sequence: 0xFFFFFFFD,
            witness: [<<0x51>>]
          },
          %Tx.In{
            prev_hash: elem(conflict_prevout, 0),
            prev_index: 0,
            script_sig: <<>>,
            sequence: 0xFFFFFFFD,
            witness: [<<0x51>>]
          }
        ],
        outputs: [%Tx.Out{value: 49_000, script_pubkey: @spk}],
        locktime: 0
      })

    :sys.replace_state(relay, fn st ->
      orph =
        Exnode.P2P.TxRelay.Orphanage.store(
          Exnode.P2P.TxRelay.Orphanage.from_state(st),
          orphan,
          peer
        )

      Exnode.P2P.TxRelay.Orphanage.into_state(orph, st)
    end)

    # Trigger async check of orphan.
    send(
      relay,
      {:mempool_block, :connected, [%{txid: parent_txid, wtxid: parent_txid, prevouts: []}],
       <<41::256>>}
    )

    orphan_w = orphan.wtxid
    assert_receive {:orphan_in_flight, ^orphan_w}, 1_000

    # A block connects spending `conflict_prevout` (conflicting with orphan without
    # confirming orphan itself) while orphan is in flight.
    send(
      relay,
      {:mempool_block, :connected,
       [%{txid: <<99::256>>, wtxid: <<99::256>>, prevouts: [conflict_prevout]}], <<42::256>>}
    )

    wait_until(fn -> TxRelay.orphans(relay) == [] end)

    # Stale :missing_inputs verdict arrives: must NOT resurrect the conflicted orphan.
    ConflictOrphanMempool.release_held(
      mp,
      {:error, %{result: :missing_inputs, reason: "bad-txns-inputs-missingorspent"}}
    )

    _ = :sys.get_state(relay)
    assert TxRelay.orphans(relay) == []
  end
end
