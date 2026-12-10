defmodule Exnode.P2P.Wave4HardeningTest do
  use ExUnit.Case, async: true
  import Exnode.Test.Wait

  alias Exnode.Chain.HeaderIndex
  alias Exnode.ChainParams
  alias Exnode.Codec.{Header, Tx}

  alias Exnode.P2P.{
    BlockDownload,
    CompactBlock,
    Connman,
    DecodeBudget,
    Discouraged,
    FilterServing,
    Frame,
    FrameBuffer,
    Listener,
    Message,
    NetAddr,
    Peer,
    TxRelay
  }

  alias Exnode.P2P.TxRelay.RequestTracker
  alias Exnode.Test.BlockBuilder, as: BB

  @p ChainParams.get(:regtest)

  defmodule StubHeaders do
    use GenServer
    def start_link(idx), do: GenServer.start_link(__MODULE__, idx)
    def init(idx), do: {:ok, idx}
    def handle_call(:index, _f, idx), do: {:reply, idx, idx}
    def handle_call(:best_header, _f, idx), do: {:reply, HeaderIndex.best(idx), idx}
  end

  defmodule StubChain do
    use GenServer
    def start_link(arg), do: GenServer.start_link(__MODULE__, arg)
    def init({test, tip, held}), do: {:ok, %{test: test, tip: tip, held: held}}
    def handle_call(:tip, _f, st), do: {:reply, st.tip, st}

    def handle_call({:have_many, hashes}, _f, st) do
      if st.test, do: send(st.test, {:checked, length(hashes)})
      {:reply, hashes |> Enum.filter(&MapSet.member?(st.held, &1)) |> MapSet.new(), st}
    end
  end

  defp dummy_peer, do: spawn_link(fn -> Process.sleep(:infinity) end)

  defp header_chain(n) do
    idx = HeaderIndex.new()

    {idx, entries} =
      Enum.reduce(0..n, {idx, []}, fn h, {idx, acc} ->
        prev = List.first(acc)

        hdr = %Header{
          version: 1,
          prev_hash: (prev && prev.hash) || <<0::256>>,
          merkle_root: <<h::256>>,
          time: h,
          bits: 0x207FFFFF,
          nonce: 0,
          hash: :crypto.hash(:sha256, <<h::32>>),
          raw: <<h::32>>
        }

        e = HeaderIndex.make_entry(hdr, prev)
        {HeaderIndex.insert(idx, e), [e | acc]}
      end)

    {idx, Enum.reverse(entries)}
  end

  defp make_tx(inputs, tag) do
    {:ok, tx} =
      %Tx{
        version: 2,
        locktime: tag,
        inputs:
          for(
            {h, i} <- inputs,
            do: %Tx.In{prev_hash: h, prev_index: i, script_sig: <<>>, sequence: 0xFFFFFFFF}
          ),
        outputs: [%Tx.Out{value: 10_000, script_pubkey: <<0, 20, 0::160>>}]
      }
      |> Tx.encode()
      |> IO.iodata_to_binary()
      |> Tx.decode_exact()

    tx
  end

  describe "BlockDownload budget saturation & compact-block checking reservation" do
    test "stall_decision/5 pure table matches Core stall marking semantics" do
      assert BlockDownload.stall_decision(false, true, true, :p1, :p2) == {:mark, :p1}
      assert BlockDownload.stall_decision(true, true, true, :p1, :p2) == :none
      assert BlockDownload.stall_decision(false, false, true, :p1, :p2) == :none
      assert BlockDownload.stall_decision(false, true, false, :p1, :p2) == :none
      assert BlockDownload.stall_decision(false, true, true, :p2, :p2) == :none
      assert BlockDownload.stall_decision(false, true, true, nil, :p2) == :none
    end

    test "max_bytes saturation halts walk early (no 1024-block probe storm) while preserving stall detection" do
      {idx, entries} = header_chain(1_500)
      {:ok, headers} = StubHeaders.start_link(idx)
      {:ok, chain} = StubChain.start_link({self(), hd(entries), MapSet.new()})

      {:ok, bd} =
        BlockDownload.start_link(
          headers: headers,
          chain: chain,
          params: %{pow_target_spacing: 600},
          max_bytes: 1_000_000,
          initial_estimate: 1_000_000
        )

      best = List.last(entries)
      p1 = dummy_peer()
      p2 = dummy_peer()

      picks1 = BlockDownload.request(bd, p1, best.hash)
      assert length(picks1) == 1

      drain_checked = fn f, acc ->
        receive do
          {:checked, n} -> f.(f, acc + n)
        after
          0 -> acc
        end
      end

      assert drain_checked.(drain_checked, 0) <= 16

      # Peer 2 asks while budget is saturated: gets [], probes at most 1 chunk (not 1,024!),
      # AND still marks p1 (holder of first in-flight block) as stalling per anti-DoS policy.
      assert BlockDownload.request(bd, p2, best.hash) == []
      assert drain_checked.(drain_checked, 0) <= 16
      assert Map.has_key?(:sys.get_state(bd).stalling_since, p1)
    end

    test "rebuilt/4 refuses to steal :checking and clears previous :requested owner's stalling mark" do
      {idx, entries} = header_chain(10)
      {:ok, headers} = StubHeaders.start_link(idx)
      {:ok, chain} = StubChain.start_link({nil, hd(entries), MapSet.new()})

      {:ok, bd} =
        BlockDownload.start_link(
          headers: headers,
          chain: chain,
          params: %{pow_target_spacing: 600}
        )

      p1 = dummy_peer()
      p2 = dummy_peer()
      h1 = Enum.at(entries, 1).hash
      h2 = Enum.at(entries, 2).hash

      # 1. p1 holds :requested for h2 and is marked stalling; p2 rebuilds h2 -> clears p1's stall mark!
      assert BlockDownload.mark(bd, p1, h2) == true
      :sys.replace_state(bd, &%{&1 | stalling_since: %{p1 => 123}})
      assert BlockDownload.rebuilt(bd, p2, h2, 40_000) == true
      assert BlockDownload.in_flight_state(bd, h2) == {:checking, p2}
      refute Map.has_key?(:sys.get_state(bd).stalling_since, p1)
      BlockDownload.checked(bd, p2, h2, true)
      wait_until(fn -> BlockDownload.in_flight_state(bd, h2) == nil end)

      # 2. p1 holds :checking for h1; p2 attempting rebuilt/4 is refused cleanly.
      assert BlockDownload.mark(bd, p1, h1) == true
      assert BlockDownload.received(bd, p1, h1, 50_000) == true
      assert BlockDownload.in_flight_state(bd, h1) == {:checking, p1}

      assert BlockDownload.rebuilt(bd, p2, h1, 60_000) == false
      assert BlockDownload.in_flight_state(bd, h1) == {:checking, p1}
      assert BlockDownload.stats(bd).bytes == 50_000

      BlockDownload.checked(bd, p2, h1, false)
      assert BlockDownload.in_flight_state(bd, h1) == {:checking, p1}

      BlockDownload.checked(bd, p1, h1, true)
      wait_until(fn -> BlockDownload.in_flight_state(bd, h1) == nil end)
      assert BlockDownload.stats(bd).bytes == 0
    end
  end

  describe "DecodeBudget, FrameBuffer & CompactBlock binary retention" do
    test "DecodeBudget re-entrant same-pid acquire/release leaks zero bytes or holders" do
      name = :"db_reentrant_#{System.unique_integer([:positive])}"
      start_supervised!({DecodeBudget, name: name, bytes: 1_000_000})

      res =
        DecodeBudget.with_budget(name, 200_000, fn ->
          assert %{available: 800_000, holders: 1} = DecodeBudget.info(name)

          DecodeBudget.with_budget(name, 300_000, fn ->
            assert %{available: 500_000, holders: 2} = DecodeBudget.info(name)
            :inner_ok
          end)
        end)

      assert res == :inner_ok
      wait_until(fn -> match?(%{available: 1_000_000, holders: 0}, DecodeBudget.info(name)) end)
    end

    test "FrameBuffer.own_payload copies small payloads sliced from a sub-binary of a 2 MB buffer" do
      body = :binary.copy(<<0x42>>, 128)
      small_frame = IO.iodata_to_binary(Frame.encode(@p.magic, "inv", body))
      huge_backing = :binary.copy(<<0>>, 2_000_000) <> small_frame
      sub = binary_part(huge_backing, 2_000_000, byte_size(small_frame))
      assert :binary.referenced_byte_size(sub) >= 2_000_000

      fb = FrameBuffer.from_binary(sub)
      assert {:ok, "inv", payload, _rest} = FrameBuffer.next(fb, @p.magic)
      assert byte_size(payload) == 128
      assert :binary.referenced_byte_size(payload) < 4_096
    end

    test "CompactBlock.decode detaches BOTH header.raw and prefilled tx binaries from large payloads" do
      cb = BB.coinbase(1, 50 * 100_000_000)
      blk = BB.build(@p.genesis.header, [cb])

      cmpct = %CompactBlock{
        header: blk.header,
        nonce: 42,
        short_ids: Enum.to_list(1..5_000),
        prefilled: [{0, cb}]
      }

      raw = CompactBlock.encode(cmpct)
      assert byte_size(raw) > 30_000
      assert {:ok, decoded} = CompactBlock.decode(raw)
      [{0, prefilled_cb}] = decoded.prefilled
      assert :binary.referenced_byte_size(decoded.header.raw) < 4_096
      assert :binary.referenced_byte_size(prefilled_cb.raw) < 4_096
    end
  end

  describe "Peer lifecycle, pre-handshake DoS gate & Connman resilience" do
    test "inbound peer times out if {:socket_ready, sock} never arrives" do
      {idx, _} = header_chain(1)
      {:ok, headers} = StubHeaders.start_link(idx)

      node = %{
        params: @p,
        headers: headers,
        services: 0,
        user_agent: "/test/",
        tick_ms: nil
      }

      {:ok, pid} = Peer.start_link(%{node: node, conn_type: :inbound, socket_timeout_ms: 50})
      Process.unlink(pid)
      ref = Process.monitor(pid)
      assert_receive {:DOWN, ^ref, :process, ^pid, {:shutdown, :socket_timeout}}, 1_000
    end

    test "inbound peer handles already-closed socket on {:socket_ready, sock} without MatchError" do
      {idx, _} = header_chain(1)
      {:ok, headers} = StubHeaders.start_link(idx)
      {:ok, lsock} = :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true])
      {:ok, port} = :inet.port(lsock)
      {:ok, client} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false])
      {:ok, server_sock} = :gen_tcp.accept(lsock)
      :gen_tcp.close(server_sock)
      :gen_tcp.close(client)
      :gen_tcp.close(lsock)

      node = %{
        params: @p,
        headers: headers,
        services: 0,
        user_agent: "/test/",
        tick_ms: nil
      }

      {:ok, pid} = Peer.start_link(%{node: node, conn_type: :inbound})
      Process.unlink(pid)
      ref = Process.monitor(pid)
      send(pid, {:socket_ready, server_sock})
      assert_receive {:DOWN, ^ref, :process, ^pid, {:shutdown, {:socket_error, _}}}, 1_000
    end

    test "pre-handshake oversized frames (in :awaiting_version and duplicate version in :awaiting_verack) bypass DecodeBudget; unregistered connman name does not crash Peer" do
      {idx, _} = header_chain(1)
      {:ok, headers} = StubHeaders.start_link(idx)
      budget = :"pre_hs_budget_#{System.unique_integer([:positive])}"
      start_supervised!({DecodeBudget, name: budget, bytes: 200_000})

      parent = self()

      holder =
        spawn_link(fn ->
          DecodeBudget.with_budget(budget, 200_000, fn ->
            send(parent, :budget_held)

            receive do
              :release -> :ok
            end
          end)
        end)

      assert_receive :budget_held, 1_000

      {:ok, lsock} = :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true])
      {:ok, port} = :inet.port(lsock)

      node = %{
        params: @p,
        headers: headers,
        # Unregistered atom name: Peer.notify_connman must not raise ArgumentError!
        connman: :unregistered_connman_for_wave4_test,
        services: 0,
        user_agent: "/test/",
        decode_budget: budget,
        tick_ms: nil
      }

      pid = start_supervised!({Peer, %{node: node, conn_type: :inbound}})
      ref = Process.monitor(pid)
      {:ok, client} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false])
      {:ok, server_sock} = :gen_tcp.accept(lsock)
      :ok = :gen_tcp.controlling_process(server_sock, pid)
      send(pid, {:socket_ready, server_sock})
      wait_until(fn -> elem(:sys.get_state(pid), 0) == :awaiting_version end)

      # 1. In :awaiting_version, 150 KB "block" is dropped before DecodeBudget.
      big_block =
        IO.iodata_to_binary(Frame.encode(@p.magic, "block", :binary.copy(<<1>>, 150_000)))

      :ok = :gen_tcp.send(client, big_block)
      wait_until(fn -> elem(:sys.get_state(pid), 1).conn.bytes_recv >= byte_size(big_block) end)
      assert DecodeBudget.info(budget).waiting == 0

      # 2. Send a valid small "version" (< min_bytes -> doesn't need DecodeBudget), entering :awaiting_verack.
      #    Notice Peer.report_stats calls notify_connman on unregistered atom -> stays alive!
      {cmd, v_payload} =
        Message.encode(
          {:version,
           %{
             version: 70016,
             services: 9,
             time: 1_700_000_000,
             addr_recv: %{services: 0, net: :ipv6, addr: <<0::128>>, port: 0},
             nonce: 12345,
             user_agent: "/test/",
             start_height: 0,
             relay: false
           }}
        )

      :ok = :gen_tcp.send(client, IO.iodata_to_binary(Frame.encode(@p.magic, cmd, v_payload)))
      wait_until(fn -> elem(:sys.get_state(pid), 0) == :awaiting_verack end)
      assert Process.alive?(pid)

      # 3. In :awaiting_verack, an oversized duplicate "version" is ALSO ignored before DecodeBudget!
      dup_ver =
        IO.iodata_to_binary(Frame.encode(@p.magic, "version", :binary.copy(<<2>>, 150_000)))

      prev_recv = elem(:sys.get_state(pid), 1).conn.bytes_recv
      :ok = :gen_tcp.send(client, dup_ver)

      wait_until(fn ->
        elem(:sys.get_state(pid), 1).conn.bytes_recv >= prev_recv + byte_size(dup_ver)
      end)

      assert DecodeBudget.info(budget).waiting == 0
      assert %{handshake_done: false} = Peer.info(pid)

      send(holder, :release)
      :gen_tcp.close(client)
      assert_receive {:DOWN, ^ref, :process, ^pid, {:shutdown, {:closed, _}}}, 1_000
      :gen_tcp.close(lsock)
    end
  end

  describe "RequestTracker tombstone cleanup & TxRelay idempotency/pause/orphan yield" do
    test "RequestTracker purges ready & expiry gb_trees entries including multi-peer waiting drop_peer + complete" do
      p1 = dummy_peer()
      p2 = dummy_peer()
      peers = %{p1 => %{}, p2 => %{}}
      h1 = :crypto.hash(:sha256, "tx1")
      h2 = :crypto.hash(:sha256, "tx2")
      h3 = :crypto.hash(:sha256, "tx3")

      # Both p1 and p2 announce h1 -> p1 becomes :requested, p2 parks in waiting[h1].
      rt =
        RequestTracker.new()
        |> RequestTracker.put(p1, {:wtxid, h1}, true, 1_000)
        |> RequestTracker.put(p2, {:wtxid, h1}, false, 1_000)
        |> RequestTracker.put(p1, {:wtxid, h2}, true, 2_000)
        |> RequestTracker.put(p2, {:wtxid, h3}, false, 3_000)

      {rt, picks} = RequestTracker.take_picks(rt, peers, 1_500)
      {rt, _per_peer} = RequestTracker.finalize_picks(rt, picks, fn _ -> false end, 1_500)
      assert :gb_trees.size(rt.expiry) == 1
      assert Map.has_key?(rt.waiting, h1)

      # p2 disconnects while parked in waiting[h1]; then p1 completes h1 -> ZERO tombstones re-injected!
      rt = RequestTracker.drop_peer(rt, p2)
      refute Map.has_key?(rt.waiting, h1)
      rt = RequestTracker.complete(rt, p1, h1)
      assert :gb_trees.size(rt.expiry) == 0
      assert :gb_trees.size(rt.ready) == 1

      rt = RequestTracker.delete_hashes(rt, [h2])
      assert :gb_trees.size(rt.ready) == 0
      assert :gb_trees.size(rt.expiry) == 0
    end

    defmodule TrickleMempool do
      use GenServer
      def start_link(txs), do: GenServer.start_link(__MODULE__, txs)
      def init(txs), do: {:ok, Map.new(txs, &{&1.txid, &1})}
      def handle_call(:sequence, _f, st), do: {:reply, 10, st}

      def handle_call({:extract_best, txids, n}, _f, st) do
        found =
          txids
          |> Enum.uniq()
          |> Enum.filter(&Map.has_key?(st, &1))
          |> Enum.take(n)
          |> Enum.map(fn id ->
            tx = st[id]
            %{txid: tx.txid, wtxid: tx.wtxid, tx: tx, fee: 10_000, vsize: 100}
          end)

        {found, Enum.drop(txids, length(found))}
        |> then(&{:reply, &1, st})
      end
    end

    test "TxRelay pauses trickling via peer paused_flag without poisoning known bloom or last_inv_seq" do
      tx = make_tx([{:crypto.strong_rand_bytes(32), 0}], 1)
      {:ok, mp} = TrickleMempool.start_link([tx])
      clock = :atomics.new(1, [])
      :atomics.put(clock, 1, 1_000_000)

      {:ok, r} =
        TxRelay.start_link(mempool: mp, tick_ms: nil, clock: fn -> :atomics.get(clock, 1) end)

      paused_flag = :atomics.new(1, signed: false)
      :atomics.put(paused_flag, 1, 1)

      TxRelay.connected(r, self(), %{
        wtxid_relay: true,
        preferred: true,
        relay_txs: true,
        inbound: false,
        paused_flag: paused_flag
      })

      assert_receive {:send, {:feefilter, _}}, 1_000
      TxRelay.announce(r, tx)

      # Advance past inv_delay while paused: no inv sent, known stays nil, last_inv_seq stays 0!
      :atomics.add(clock, 1, 60_000)
      send(r, :tick)
      _ = TxRelay.orphans(r)
      refute_received {:send, {:inv, _}}
      peer_st = :sys.get_state(r).peers[self()]
      assert peer_st.known == nil
      assert peer_st.last_inv_seq == 0
      assert tx.txid in peer_st.to_send

      # Unpause and advance: inv is now delivered cleanly!
      :atomics.put(paused_flag, 1, 0)
      :atomics.add(clock, 1, 60_000)
      send(r, :tick)
      assert_receive {:send, {:inv, [%{type: :wtx, hash: wtxid}]}}, 1_000
      assert wtxid == tx.wtxid
    end

    defmodule MissingInputsMempool do
      use GenServer
      def start_link(arg), do: GenServer.start_link(__MODULE__, arg)
      def init({parent_wtxid, ctr}), do: {:ok, %{parent: parent_wtxid, have: false, ctr: ctr}}
      def handle_call({:has, _h, _k}, _f, st), do: {:reply, false, st}
      def handle_call({:has_many, _hs, _k}, _f, st), do: {:reply, MapSet.new(), st}
      def handle_call({:extract_best, txids, _n}, _f, st), do: {:reply, {[], txids}, st}
      def handle_call({:submit_package, _}, _f, st), do: {:reply, %{state: :error}, st}

      def handle_call({:accept, tx, _}, _f, st) do
        if tx.wtxid == st.parent do
          {:reply, {:ok, %{}}, %{st | have: true}}
        else
          if st.have do
            Process.sleep(5)
            :counters.add(st.ctr, 1, 1)
          end

          {:reply, {:error, %{result: :missing_inputs, reason: "missing-inputs"}}, st}
        end
      end
    end

    test "TxRelay :connected is idempotent on resync and yields between :missing_inputs orphans" do
      parent = make_tx([{:crypto.strong_rand_bytes(32), 0}], 0)
      ctr = :counters.new(1, [])
      {:ok, mp} = MissingInputsMempool.start_link({parent.wtxid, ctr})
      {:ok, r} = TxRelay.start_link(mempool: mp, tick_ms: nil)

      info = %{wtxid_relay: true, preferred: true, relay_txs: true, inbound: false}
      TxRelay.connected(r, self(), info)
      assert_receive {:send, {:feefilter, _}}, 1_000

      TxRelay.inv(r, self(), [%{type: :wtx, hash: :crypto.strong_rand_bytes(32)}])
      known_before = :sys.get_state(r).peers[self()].known_in
      assert known_before != nil
      TxRelay.connected(r, self(), info)
      _ = TxRelay.orphans(r)
      refute_received {:send, {:feefilter, _}}
      assert :sys.get_state(r).peers[self()].known_in == known_before

      attacker = dummy_peer()
      TxRelay.connected(r, attacker, info)

      for i <- 1..30 do
        missing_parent = :crypto.strong_rand_bytes(32)

        :ok =
          TxRelay.received_tx(r, attacker, make_tx([{parent.txid, i}, {missing_parent, 0}], i))
      end

      :ok = TxRelay.received_tx(r, self(), parent)
      wait_until(fn -> :counters.get(ctr, 1) >= 1 end)

      # Deterministic turn-level interleaving: our inv returns before all 30 orphans finish!
      :ok = TxRelay.inv(r, self(), [%{type: :wtx, hash: :crypto.strong_rand_bytes(32)}])
      assert :counters.get(ctr, 1) < 30
      wait_until(fn -> :counters.get(ctr, 1) == 30 end)
    end
  end

  describe "Supervision resilience & DRY primitives" do
    defmodule AcceptAllConnman do
      use GenServer
      def start_link(_), do: GenServer.start_link(__MODULE__, :ok)
      def init(:ok), do: {:ok, :ok}
      def handle_call({:accept_inbound?, _}, _f, st), do: {:reply, true, st}
    end

    test "Listener survives absent Connman AND absent PeerSup without crashing" do
      {:ok, listener1} =
        Listener.start_link(
          port: 0,
          connman: :nonexistent_connman_for_test,
          peer_sup: :nonexistent_peer_sup_for_test,
          node: %{params: @p, services: 0}
        )

      port1 = Listener.port(listener1)
      {:ok, sock1} = :gen_tcp.connect({127, 0, 0, 1}, port1, [:binary, active: false])
      assert {:error, :closed} = :gen_tcp.recv(sock1, 0, 1_000)
      assert Process.alive?(listener1)

      # Alive Connman, dead PeerSup: start_peer_child catches :exit cleanly!
      {:ok, cm} = AcceptAllConnman.start_link([])

      {:ok, listener2} =
        Listener.start_link(
          port: 0,
          connman: cm,
          peer_sup: :nonexistent_peer_sup_for_test,
          node: %{params: @p, services: 0}
        )

      port2 = Listener.port(listener2)
      {:ok, sock2} = :gen_tcp.connect({127, 0, 0, 1}, port2, [:binary, active: false])
      assert {:error, :closed} = :gen_tcp.recv(sock2, 0, 1_000)
      assert Process.alive?(listener2)
    end

    test "Connman.fit_fds/2 handles :infinity, :unknown, nil, and integer limits safely" do
      assert Connman.fit_fds(200, nil) == 200
      assert Connman.fit_fds(200, :unknown) == 200
      assert Connman.fit_fds(200, :infinity) == 200
      assert Connman.fit_fds(200, 600) == 100
      assert Connman.fit_fds(200, 100) == 0
    end

    test "FilterServing survives unavailable BlockFilter process without disconnecting peer" do
      {idx, entries} = header_chain(1_001)
      {:ok, headers} = StubHeaders.start_link(idx)
      stop = List.last(entries)

      st = %{
        node: %{
          headers: headers,
          services: Message.service(:compact_filters),
          filter_index: :nonexistent_filter_index_for_test
        }
      }

      assert {:ok, ^st} =
               FilterServing.serve_cfilters(st, %{
                 filter_type: 0,
                 start_height: 1_000,
                 stop_hash: stop.hash
               })

      assert {:ok, ^st} =
               FilterServing.serve_cfheaders(st, %{
                 filter_type: 0,
                 start_height: 1_000,
                 stop_hash: stop.hash
               })

      assert {:ok, ^st} =
               FilterServing.serve_cfcheckpt(st, %{filter_type: 0, stop_hash: stop.hash})
    end

    test "shared Frame.parse_command/1 and Discouraged.local?/1 delegation" do
      assert Frame.parse_command("ping" <> <<0::64>>) == {:ok, "ping"}
      assert Frame.parse_command("blocktxn" <> <<0::32>>) == {:ok, "blocktxn"}
      assert Frame.parse_command("ping" <> <<0, 1, 0::48>>) == :error
      assert Frame.parse_command(<<0x01, 0::88>>) == :error
      assert Frame.parse_command("short") == :error

      assert Discouraged.local?({:ipv4, <<127, 0, 0, 1>>}) ==
               NetAddr.local?({:ipv4, <<127, 0, 0, 1>>})

      assert Discouraged.local?({:ipv6, <<1::128>>}) == NetAddr.local?({:ipv6, <<1::128>>})
      refute Discouraged.local?({:ipv4, <<8, 8, 8, 8>>})
    end
  end
end
