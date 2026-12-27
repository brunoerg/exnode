defmodule Exnode.P2P.PeerServingTest do
  @moduledoc """
  `Peer` serving past the happy path (Core `ProcessGetBlockData`,
  `ProcessGetBlockTxn`, GETHEADERS, `PrepareBlockFilterRequest`), over a
  socket, against a node holding the 150-block regtest chain:

  * getdata for a block we do not have, or one that was never connected: notfound;
    a block a reorg left is served for 30 days, by time and by work;
  * a NODE_NETWORK_LIMITED node serves its last 288 (+2) blocks and
    disconnects a peer asking below them;
  * getblocktxn: the txs of a recent block, the whole block when it is
    10 or more deep, nothing for an unknown block, misbehaviour for an
    index past the block's txs;
  * getheaders with a locator over 101 entries disconnects; during IBD it is
    answered like any other, but with an empty headers message while the
    active chain has less than the minimum chain work;
  * a block is announced, and in headers, only once getdata can serve it;
  * BIP157: a filter type other than basic, a start above the stop
    height, or too wide a range disconnects; a range the index has not
    reached gets no answer; getcfheaders from height 0 has an all-zero
    previous header;
  * getheaders without a locator gets the header of the stop block alone, or
    no answer; mempool and the bloom filter messages (BIP37) disconnect.
  """
  use Exnode.NodeCase
  import Bitwise

  alias Exnode.Chain.{Headers, State}
  alias Exnode.Clock
  alias Exnode.Codec.Block
  alias Exnode.Index.BlockFilter, as: Index
  alias Exnode.P2P.{CompactBlock, Frame, Message}
  alias Exnode.Test.BlockBuilder, as: BB

  @chain Path.expand("../../fixtures/regtest/chain150.bin", __DIR__)
  @p Exnode.ChainParams.get(:regtest)
  @coin 100_000_000

  setup_all do
    %{bs: for(raw <- BB.read_chain(@chain), do: elem(Block.decode_exact(raw), 1))}
  end

  setup %{tmp_dir: dir, bs: bs} do
    node = TestNode.start(dir, block_filter_index: true, peer_block_filters: true)
    TestNode.load_chain(node, bs)
    State.commit_now(node.n.chain_state)
    :ok = Index.sync_to(node.n.filter_index, List.last(bs).header.hash)
    %{n: node.n}
  end

  # A peer the node dialed, serving with `services` (default NETWORK |
  # WITNESS | COMPACT_FILTERS), its clock just after `tip_time` (not in IBD).
  defp peer(n, tip_time, services \\ 9 ||| Message.service(:compact_filters), opts \\ []) do
    clock = Clock.new()
    Clock.set(clock, tip_time + 10)

    {pid, sock, ref} =
      FakePeer.connect_from(
        n,
        [
          node: %{clock: clock, tick_ms: nil, filter_index: n.filter_index, services: services},
          monitor: true
        ] ++ opts
      )

    wait_until(fn -> match?({{:ready, _}, _}, :sys.get_state(pid)) end)
    {pid, sock, ref}
  end

  defp assert_stopped(ref, reason),
    do: assert_receive({:DOWN, ^ref, :process, _, {:shutdown, ^reason}}, 5_000)

  # Decoded messages the node sent before answering a ping sent now.
  defp before_pong(sock) do
    nonce = System.unique_integer([:positive])
    :ok = FakePeer.send_msgs(sock, {:ping, nonce})
    collect(sock, nonce, <<>>, [])
  end

  defp collect(sock, nonce, buf, acc) do
    case Frame.decode(@p.magic, buf) do
      {:ok, "pong", <<^nonce::little-64>>, _} ->
        Enum.reverse(acc)

      {:ok, cmd, payload, rest} ->
        m =
          case Message.decode(cmd, payload) do
            {:ok, m} -> m
            _ -> {String.to_atom(cmd), payload}
          end

        collect(sock, nonce, rest, [m | acc])

      _ ->
        {:ok, data} = :gen_tcp.recv(sock, 0, 5_000)
        collect(sock, nonce, buf <> data, acc)
    end
  end

  defp block_item(hash), do: %{type: :block, witness: true, hash: hash}
  defp tip_time(bs), do: List.last(bs).header.time

  # Unlike `TestNode.load_chain/2` for a branch too, whose first blocks are only stored.
  defp submit(n, blocks) do
    for b <- blocks, do: {:ok, _} = State.submit_block(n.chain_state, b)
    State.commit_now(n.chain_state)
  end

  describe "getdata" do
    test "a block we do not have, or one that was never connected: notfound", %{n: n, bs: bs} do
      # A competing 150 (equal work: stored, not active).
      fork = BB.build(Enum.at(bs, 148).header, [BB.coinbase(150, 25 * @coin, <<0x52>>)])
      {:ok, _} = State.submit_block(n.chain_state, fork)
      {_pid, sock, _ref} = peer(n, tip_time(bs))

      for hash <- [<<5::256>>, fork.header.hash] do
        :ok = FakePeer.send_msgs(sock, {:getdata, [block_item(hash)]})
        assert {:notfound, [%{hash: ^hash}]} = List.last(before_pong(sock))
      end
    end

    test "a block that a reorg left: served for 30 days", %{n: n, bs: bs} do
      stale = List.last(bs)

      mine = fn prev, height, opts ->
        BB.build(prev, [BB.coinbase(height, 25 * @coin, <<0x52>>)], opts)
      end

      b150 = mine.(Enum.at(bs, 148).header, 150, [])
      b151 = mine.(b150.header, 151, [])
      submit(n, [b150, b151])
      assert State.tip(n.chain_state).hash == b151.header.hash

      get = fn sock ->
        items = [
          block_item(stale.header.hash),
          %{block_item(stale.header.hash) | type: :cmpct_block}
        ]

        :ok = FakePeer.send_msgs(sock, {:getdata, items})

        for {kind, _} = msg <- before_pong(sock),
            kind in [:block, :cmpctblock, :notfound],
            do: msg
      end

      {_pid, sock, _ref} = peer(n, b151.header.time)
      raw = stale.raw
      assert [{:block, ^raw}, {:cmpctblock, _}] = get.(sock)

      # A minute less than 30 days before the best header, then 30 days.
      limit = 30 * 86_400
      b152 = mine.(b151.header, 152, time: stale.header.time + limit - 60)
      submit(n, [b152])
      {_pid, sock, _ref} = peer(n, b152.header.time)
      assert [{:block, ^raw}, {:cmpctblock, _}] = get.(sock)

      b153 = mine.(b152.header, 153, time: stale.header.time + limit)
      submit(n, [b153])
      {_pid, sock, _ref} = peer(n, b153.header.time)
      assert [{:notfound, _}, {:notfound, _}] = get.(sock)
    end

    test "a block that a reorg left, with 30 days of work since: notfound", %{n: n, bs: bs} do
      stale = List.last(bs)
      prev = Enum.at(bs, 148).header
      b150 = BB.build(prev, [BB.coinbase(150, 25 * @coin, <<0x52>>)])
      b151 = BB.build(b150.header, [BB.coinbase(151, 25 * @coin)])
      submit(n, [b150, b151])

      # One block is 10 minutes of work: 4,319 more than the stale one, then 4,320.
      headers = Enum.scan(1..4_319, b151.header, fn _, h -> BB.next_header(h) end)
      {below, [last]} = Enum.split(headers, 4_318)
      Headers.process_headers(n.headers, below)
      wait_until(fn -> Headers.best_header(n.headers).hash == List.last(below).hash end)
      {_pid, sock, _ref} = peer(n, b151.header.time)
      :ok = FakePeer.send_msgs(sock, {:getdata, [block_item(stale.header.hash)]})
      assert {:block, _} = List.last(before_pong(sock))

      Headers.process_headers(n.headers, [last])
      wait_until(fn -> Headers.best_header(n.headers).hash == last.hash end)
      :ok = FakePeer.send_msgs(sock, {:getdata, [block_item(stale.header.hash)]})
      assert {:notfound, _} = List.last(before_pong(sock))
    end

    test "NODE_NETWORK_LIMITED: the last 288 (+2) blocks are served, older ones disconnect",
         %{n: n, bs: bs} do
      {extra, _} =
        Enum.map_reduce(151..295, List.last(bs).header, fn h, prev ->
          b = BB.build(prev, [BB.coinbase(h, 25 * @coin)])
          {b, b.header}
        end)

      TestNode.load_chain(n, extra)
      State.commit_now(n.chain_state)
      all = bs ++ extra
      limited = Message.service(:network_limited) ||| Message.service(:witness)
      {_pid, sock, ref} = peer(n, List.last(all).header.time, limited)

      # Height 5: 290 below the tip, the edge of the window.
      b5 = Enum.at(all, 4)
      :ok = FakePeer.send_msgs(sock, {:getdata, [block_item(b5.header.hash)]})
      [{"block", raw}] = FakePeer.recv(sock, ["block"], 1)
      assert raw == b5.raw

      :ok = FakePeer.send_msgs(sock, {:getdata, [block_item(Enum.at(all, 3).header.hash)]})
      assert_stopped(ref, :request_below_network_limited_threshold)
    end
  end

  describe "getblocktxn" do
    defp getblocktxn(hash, indexes),
      do: {:getblocktxn, CompactBlock.encode_getblocktxn(hash, indexes)}

    test "a recent block: the requested txs", %{n: n, bs: bs} do
      b = List.last(bs)
      {_pid, sock, _ref} = peer(n, tip_time(bs))
      :ok = FakePeer.send_msgs(sock, getblocktxn(b.header.hash, [0]))
      [{"blocktxn", payload}] = FakePeer.recv(sock, ["blocktxn"], 1)
      {:ok, hash, [tx]} = CompactBlock.decode_blocktxn(payload)
      assert hash == b.header.hash and tx.txid == hd(b.txs).txid
    end

    test "a block 10 deep: the whole block", %{n: n, bs: bs} do
      b = Enum.at(bs, 139)
      {_pid, sock, _ref} = peer(n, tip_time(bs))
      :ok = FakePeer.send_msgs(sock, getblocktxn(b.header.hash, [0]))
      [{"block", raw}] = FakePeer.recv(sock, ["block"], 1)
      assert raw == b.raw
    end

    test "an unknown block: no answer", %{n: n, bs: bs} do
      {pid, sock, _ref} = peer(n, tip_time(bs))
      :ok = FakePeer.send_msgs(sock, getblocktxn(<<5::256>>, [0]))
      refute Enum.any?(before_pong(sock), &match?({k, _} when k in [:blocktxn, :block], &1))
      assert Process.alive?(pid)
    end

    test "an index past the block's txs is misbehaviour", %{n: n, bs: bs} do
      b = List.last(bs)
      {_pid, sock, ref} = peer(n, tip_time(bs))
      :ok = FakePeer.send_msgs(sock, getblocktxn(b.header.hash, [length(b.txs)]))
      assert_stopped(ref, {:misbehaving, "getblocktxn with out-of-bounds tx indices"})
    end
  end

  test "getheaders with a locator over 101 entries disconnects (post-IBD and during IBD)", %{
    n: n,
    bs: bs
  } do
    {_pid, sock, ref} = peer(n, tip_time(bs))
    locator = for i <- 1..(Message.max_locator_sz() + 1), do: <<i::256>>
    :ok = FakePeer.send_msgs(sock, {:getheaders, %{locator: locator, hash_stop: <<0::256>>}})
    assert_stopped(ref, :locator_too_large)

    # During IBD (clock 48 h ahead of tip), oversized getheaders and getblocks still disconnect.
    {_pid2, sock2, ref2} = peer(n, tip_time(bs) + 48 * 3600)
    :ok = FakePeer.send_msgs(sock2, {:getheaders, %{locator: locator, hash_stop: <<0::256>>}})
    assert_stopped(ref2, :locator_too_large)

    {_pid3, sock3, ref3} = peer(n, tip_time(bs))
    cnt = Message.max_locator_sz() + 1

    pl =
      IO.iodata_to_binary([
        <<Message.protocol_version()::little-32>>,
        Exnode.Codec.CompactSize.encode(cnt),
        :binary.copy(<<0>>, cnt * 32 + 32)
      ])

    :ok = :gen_tcp.send(sock3, Frame.encode(@p.magic, "getblocks", pl))
    assert_stopped(ref3, :locator_too_large)
  end

  test "getheaders is answered during IBD", %{n: n, bs: bs} do
    {_pid, sock, _ref} = peer(n, tip_time(bs) + 48 * 3600)
    req = {:getheaders, %{locator: [@p.genesis_hash], hash_stop: <<0::256>>}}
    :ok = FakePeer.send_msgs(sock, req)

    assert [hs] = for({:headers, hs} <- before_pong(sock), do: hs)
    assert Enum.map(hs, & &1.hash) == Enum.map(bs, & &1.header.hash)
  end

  test "getheaders below the minimum chain work: an empty headers message", %{n: n, bs: bs} do
    work = Headers.best_header(n.headers).chain_work
    req = {:getheaders, %{locator: [@p.genesis_hash], hash_stop: <<0::256>>}}

    for {min_work, count} <- [{work + 1, 0}, {work, length(bs)}] do
      params = %{@p | minimum_chain_work: min_work}
      {_pid, sock, _ref} = peer(n, tip_time(bs), 9, params: params)
      :ok = FakePeer.send_msgs(sock, req)
      assert [hs] = for({:headers, hs} <- before_pong(sock), do: hs)
      assert length(hs) == count
    end
  end

  test "getheaders with the active tip off the best-header chain: the active chain", %{
    n: n,
    bs: bs
  } do
    # A header-only fork from height 100 with more work than the 150-block
    # chain becomes the best header; the active tip stays at 150.
    fork = Enum.scan(1..60, Enum.at(bs, 99).header, fn _, prev -> BB.next_header(prev) end)
    Headers.process_headers(n.headers, fork)
    wait_until(fn -> Headers.best_header(n.headers).hash == List.last(fork).hash end)

    {_pid, sock, _ref} = peer(n, tip_time(bs))
    hashes = fn msgs -> for {:headers, hs} <- msgs, h <- hs, do: h.hash end
    active = for b <- bs, do: b.header.hash

    :ok =
      FakePeer.send_msgs(
        sock,
        {:getheaders, %{locator: [@p.genesis_hash], hash_stop: <<0::256>>}}
      )

    assert hashes.(before_pong(sock)) == active

    # A fork entry in the locator is skipped; hash_stop ends the answer.
    loc = [List.last(fork).hash, Enum.at(bs, 49).header.hash]

    :ok =
      FakePeer.send_msgs(
        sock,
        {:getheaders, %{locator: loc, hash_stop: Enum.at(bs, 119).header.hash}}
      )

    assert hashes.(before_pong(sock)) == Enum.slice(active, 50..119)
  end

  test "a block is announced, and in headers, once it is committed: getdata has it then", %{
    tmp_dir: dir,
    bs: bs
  } do
    # The active tip gets ahead of the committed one, as it does while a commit
    # is written to a slow disk.
    %{n: n} = TestNode.start(Path.join(dir, "held"), commit_at_tip: false)
    {before, [last]} = Enum.split(bs, 149)
    TestNode.load_chain(n, before)
    State.commit_now(n.chain_state)
    {pid, sock, _ref} = peer(n, tip_time(bs))

    TestNode.load_chain(n, [last])
    assert State.view_tip(State.view(n.chain_state)).height == 150
    assert State.view_committed(State.view(n.chain_state)) == 149

    hash = last.header.hash
    loc = [Enum.at(bs, 147).header.hash]
    getheaders = {:getheaders, %{locator: loc, hash_stop: <<0::256>>}}

    announced? = fn msgs ->
      Enum.any?(msgs, &match?({:inv, [%{type: :block, hash: ^hash}]}, &1))
    end

    Clock.tick(pid)
    :ok = FakePeer.send_msgs(sock, getheaders)
    msgs = before_pong(sock)
    refute announced?.(msgs)
    assert [[h149]] = for({:headers, hs} <- msgs, do: hs)
    assert h149.hash == Enum.at(bs, 148).header.hash

    State.commit_now(n.chain_state)
    Clock.tick(pid)
    :ok = FakePeer.send_msgs(sock, getheaders)
    msgs = before_pong(sock)
    assert announced?.(msgs)
    assert [[_, %{hash: ^hash}]] = for({:headers, hs} <- msgs, do: hs)

    :ok = FakePeer.send_msgs(sock, {:getdata, [%{type: :block, witness: true, hash: hash}]})
    assert [{:block, raw}] = for({:block, _} = m <- before_pong(sock), do: m)
    assert raw == last.raw
  end

  describe "BIP157" do
    test "a filter type other than basic disconnects", %{n: n, bs: bs} do
      {_pid, sock, ref} = peer(n, tip_time(bs))
      stop = List.last(bs).header.hash

      :ok =
        FakePeer.send_msgs(
          sock,
          {:getcfilters, %{filter_type: 1, start_height: 0, stop_hash: stop}}
        )

      assert_stopped(ref, :unsupported_filter_type)
    end

    test "a start above the stop height disconnects", %{n: n, bs: bs} do
      {_pid, sock, ref} = peer(n, tip_time(bs))
      stop = List.last(bs).header.hash

      :ok =
        FakePeer.send_msgs(
          sock,
          {:getcfilters, %{filter_type: 0, start_height: 151, stop_hash: stop}}
        )

      assert_stopped(ref, :invalid_filter_range)
    end

    test "1,000 or more filters in one getcfilters disconnects; an unindexed range is not answered",
         %{n: n, bs: bs} do
      # 1,000 headers past the indexed chain (heights 151..1150), no blocks.
      headers =
        Stream.iterate(BB.next_header(List.last(bs).header), &BB.next_header/1)
        |> Enum.take(1_000)

      {:ok, _} = Headers.process_headers(n.headers, headers)
      stop = List.last(headers).hash
      {pid, sock, ref} = peer(n, tip_time(bs))

      :ok =
        FakePeer.send_msgs(sock, [
          {:getcfilters, %{filter_type: 0, start_height: 1_100, stop_hash: stop}},
          {:getcfheaders, %{filter_type: 0, start_height: 1_100, stop_hash: stop}},
          {:getcfcheckpt, %{filter_type: 0, stop_hash: stop}}
        ])

      msgs = before_pong(sock)
      refute Enum.any?(msgs, &match?({k, _} when k in [:cfilter, :cfheaders, :cfcheckpt], &1))
      assert Process.alive?(pid)

      :ok =
        FakePeer.send_msgs(
          sock,
          {:getcfilters, %{filter_type: 0, start_height: 150, stop_hash: stop}}
        )

      assert_stopped(ref, :too_many_filters_requested)
    end

    test "getcfheaders from height 0: the previous header is all zeros", %{n: n, bs: bs} do
      {_pid, sock, _ref} = peer(n, tip_time(bs))
      stop = List.last(bs).header.hash

      :ok =
        FakePeer.send_msgs(
          sock,
          {:getcfheaders, %{filter_type: 0, start_height: 0, stop_hash: stop}}
        )

      [{"cfheaders", payload}] = FakePeer.recv(sock, ["cfheaders"], 1)
      # filter type, stop hash, previous header, then the filter hashes
      # (Message only encodes cfheaders).
      <<0, ^stop::binary-32, prev::binary-32, rest::binary>> = payload
      {151, hashes} = Exnode.Codec.CompactSize.decode(rest)
      assert prev == <<0::256>>
      assert byte_size(hashes) == 151 * 32
    end
  end

  test "getheaders without a locator: the header of the stop block, if on the active chain", %{
    n: n,
    bs: bs
  } do
    # Known, but off the active chain.
    fork = BB.next_header(Enum.at(bs, 99).header)
    Headers.process_headers(n.headers, [fork])
    {_pid, sock, _ref} = peer(n, tip_time(bs))

    for {stop, answer} <- [
          {Enum.at(bs, 49).header.hash, [[Enum.at(bs, 49).header.hash]]},
          {@p.genesis_hash, [[@p.genesis_hash]]},
          {fork.hash, []},
          {<<1::256>>, []},
          {<<0::256>>, []}
        ] do
      :ok = FakePeer.send_msgs(sock, {:getheaders, %{locator: [], hash_stop: stop}})
      got = for {:headers, hs} <- before_pong(sock), do: Enum.map(hs, & &1.hash)
      assert got == answer
    end
  end

  test "BIP37 messages disconnect: NODE_BLOOM is not offered", %{n: n, bs: bs} do
    for cmd <- ~w(mempool filterload filteradd filterclear) do
      {_pid, sock, ref} = peer(n, tip_time(bs))
      :ok = :gen_tcp.send(sock, Frame.encode(@p.magic, cmd, <<>>))
      assert_stopped(ref, :bloom_not_offered)
    end
  end
end
