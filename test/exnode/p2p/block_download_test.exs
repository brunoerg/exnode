defmodule Exnode.P2P.BlockDownloadTest do
  @moduledoc """
  `BlockDownload.request/3` (Core `FindNextBlocksToDownload`), with stub
  headers and chain-state processes:
  * blocks we already hold are never picked, wherever they are in the window;
  * picks are the lowest-height blocks not held and not in flight, at most 16;
  * only as many candidates are checked as needed to pick them, not the whole
    1,024-block window (each check may be a disk read, and every peer waits
    on this process).
  """
  use ExUnit.Case, async: true

  alias Exnode.Chain.HeaderIndex
  alias Exnode.Codec.Header
  alias Exnode.P2P.BlockDownload

  # Stands in for Chain.Headers: replies with the index.
  defmodule StubHeaders do
    use GenServer
    def start_link(idx), do: GenServer.start_link(__MODULE__, idx)
    def init(idx), do: {:ok, idx}
    def handle_call(:index, _f, idx), do: {:reply, idx, idx}
  end

  # Stands in for Chain.State: a fixed tip, a set of held blocks, and it
  # reports how many hashes each have_many call checked.
  defmodule StubChain do
    use GenServer
    def start_link(arg), do: GenServer.start_link(__MODULE__, arg)
    def init({test, tip, held}), do: {:ok, %{test: test, tip: tip, held: held}}
    def handle_call(:tip, _f, st), do: {:reply, st.tip, st}

    def handle_call({:have_many, hashes}, _f, st) do
      send(st.test, {:checked, length(hashes)})
      {:reply, hashes |> Enum.filter(&MapSet.member?(st.held, &1)) |> MapSet.new(), st}
    end
  end

  # A header chain of `n` blocks above genesis, in the test-owned index.
  defp chain(n) do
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

  defp start(entries, idx, held_heights) do
    held = MapSet.new(held_heights, &Enum.at(entries, &1).hash)
    {:ok, headers} = StubHeaders.start_link(idx)
    {:ok, chain} = StubChain.start_link({self(), hd(entries), held})

    {:ok, bd} =
      BlockDownload.start_link(headers: headers, chain: chain, params: %{pow_target_spacing: 600})

    bd
  end

  defp checked(acc \\ 0) do
    receive do
      {:checked, n} -> checked(acc + n)
    after
      0 -> acc
    end
  end

  defp heights(entries, hashes) do
    by_hash = Map.new(entries, &{&1.hash, &1.height})
    Enum.map(hashes, &by_hash[&1])
  end

  test "picks the 16 lowest blocks not held, checking only as many as needed" do
    {idx, entries} = chain(2_000)
    # Held: a run at the start of the window and scattered ones after it.
    bd = start(entries, idx, Enum.to_list(1..20) ++ [25, 30, 31])
    best = List.last(entries)

    picked = BlockDownload.request(bd, self(), best.hash)
    assert heights(entries, picked) == Enum.to_list(21..39) -- [25, 30, 31]
    # 39 candidates hold the 16 picks: 3 chunks of 16, not the 1,024 window.
    assert checked() == 48

    # The next request starts after the blocks now in flight, for another peer.
    peer2 = spawn(fn -> Process.sleep(:infinity) end)
    picked2 = BlockDownload.request(bd, peer2, best.hash)
    assert heights(entries, picked2) == Enum.to_list(40..55)
    # The 23 held blocks are still in the window (not connected here), so they
    # are checked again: 23 + 16 picks = 39, again 3 chunks.
    assert checked() == 48
  end

  test "received: says whether the block was in flight, and removes it" do
    {idx, entries} = chain(100)
    bd = start(entries, idx, [])
    [h | _] = BlockDownload.request(bd, self(), List.last(entries).hash)
    other = Enum.at(entries, 90).hash

    # Core IsBlockRequested then RemoveBlockRequest: true once, then false.
    assert BlockDownload.received(bd, self(), h) == true
    assert BlockDownload.received(bd, self(), h) == false
    refute Map.has_key?(BlockDownload.in_flight(bd), h)
    # Never requested (height 90 is beyond the 16 picked).
    assert BlockDownload.received(bd, self(), other) == false
  end

  test "held blocks are never picked, even when most of the window is held" do
    {idx, entries} = chain(1_100)
    bd = start(entries, idx, Enum.to_list(1..1_000))
    picked = BlockDownload.request(bd, self(), List.last(entries).hash)
    # The window ends at 1,024 above the fork: 24 blocks left, 16 picked.
    assert heights(entries, picked) == Enum.to_list(1_001..1_016)
  end

  test "hedge_after_ms re-requests stuck head blocks from fast peers and evicts repeated losers" do
    {idx, entries} = chain(100)
    clock = Exnode.Clock.new()
    {:ok, headers} = StubHeaders.start_link(idx)
    {:ok, chain} = StubChain.start_link({self(), hd(entries), MapSet.new()})

    {:ok, bd} =
      BlockDownload.start_link(
        headers: headers,
        chain: chain,
        params: %{pow_target_spacing: 600},
        clock: clock,
        hedge_after_ms: 1_500,
        max_stall_ms: 4_000
      )

    best = List.last(entries)
    test_pid = self()

    slow =
      spawn(fn ->
        receive do
          {:disconnect, reason} -> send(test_pid, {:slow_disconnected, reason})
        end
      end)

    fast = spawn(fn -> Process.sleep(:infinity) end)

    # Slow peer grabs head blocks 1..16
    slow_picks = BlockDownload.request(bd, slow, best.hash)
    assert heights(entries, slow_picks) == Enum.to_list(1..16)

    # Before 1.5s, fast peer gets normal blocks 17..32 (no hedging yet)
    fast_early = BlockDownload.request(bd, fast, best.hash)
    assert heights(entries, fast_early) == Enum.to_list(17..32)

    # Advance clock by 2 seconds: slow peer's head blocks 1..4 are now eligible for hedging
    Exnode.Clock.advance(clock, 2)
    fast2 = spawn(fn -> Process.sleep(:infinity) end)
    hedged_picks = BlockDownload.request(bd, fast2, best.hash)
    assert Enum.take(heights(entries, hedged_picks), 4) == [1, 2, 3, 4]

    # Fast2 delivers all 4 hedged blocks -> releases them from slow peer and evicts slow peer after 4 losses
    for h <- Enum.take(hedged_picks, 4) do
      assert BlockDownload.received(bd, fast2, h, 1000) == true
      BlockDownload.checked(bd, fast2, h, true)
    end

    assert_receive {:slow_disconnected, :block_stalling}, 1_000
  end

  defp start_hedging(entries, idx, extra) do
    clock = Exnode.Clock.new()
    {:ok, headers} = StubHeaders.start_link(idx)
    {:ok, chain} = StubChain.start_link({self(), hd(entries), MapSet.new()})

    {:ok, bd} =
      BlockDownload.start_link(
        [
          headers: headers,
          chain: chain,
          params: %{pow_target_spacing: 600},
          clock: clock,
          hedge_after_ms: 1_500,
          max_stall_ms: 4_000
        ] ++ extra
      )

    {bd, clock}
  end

  defp sleeper, do: spawn(fn -> Process.sleep(:infinity) end)

  test "hedge requests take the hedger's slots and bytes until the block is released" do
    {idx, entries} = chain(100)
    {bd, clock} = start_hedging(entries, idx, initial_estimate: 1_000)
    best = List.last(entries)
    slow = sleeper()
    fast = sleeper()

    assert heights(entries, BlockDownload.request(bd, slow, best.hash)) == Enum.to_list(1..16)
    Exnode.Clock.advance(clock, 2)

    picks = BlockDownload.request(bd, fast, best.hash)
    assert heights(entries, picks) == [1, 2, 3, 4] ++ Enum.to_list(17..28)
    assert BlockDownload.stats(bd).bytes == 32 * 1_000
    assert BlockDownload.stats(bd).hedging == 4

    # All 16 slots are taken (4 hedges + 12 requests): a second call picks
    # nothing, where the hedges used to be free and it took 4 more each time.
    assert BlockDownload.request(bd, fast, best.hash) == []

    # The hedger delivers a hedged block: the owner's request and the hedge
    # are both released.
    [h1 | _] = picks
    assert BlockDownload.received(bd, fast, h1, 1_000) == true
    BlockDownload.checked(bd, fast, h1, true)
    stats = BlockDownload.stats(bd)
    assert stats.hedging == 3
    assert stats.bytes == 30 * 1_000

    # The hedger disconnecting releases its remaining hedges and requests.
    Process.exit(fast, :kill)
    Process.sleep(50)
    stats = BlockDownload.stats(bd)
    assert stats.hedging == 0
    assert stats.bytes == 15 * 1_000
  end

  test "hedge losses expire: an owner is evicted only for 4 losses within the window" do
    {idx, entries} = chain(200)
    {bd, clock} = start_hedging(entries, idx, hedge_loss_window_ms: 10_000)
    best = List.last(entries)
    test_pid = self()

    slow =
      spawn(fn ->
        receive do
          {:disconnect, reason} -> send(test_pid, {:slow_disconnected, reason})
        end
      end)

    assert heights(entries, BlockDownload.request(bd, slow, best.hash)) == Enum.to_list(1..16)

    # Loses 3 races, then 4 more after the window: never 4 within 10 s.
    lose = fn n ->
      Exnode.Clock.advance(clock, 2)
      hedger = sleeper()
      picks = BlockDownload.request(bd, hedger, best.hash)
      owners = BlockDownload.in_flight(bd)
      slow_hedges = Enum.filter(picks, &match?({^slow, _, _}, owners[&1]))

      for h <- Enum.take(slow_hedges, n) do
        assert BlockDownload.received(bd, hedger, h, 1_000) == true
        BlockDownload.checked(bd, hedger, h, true)
      end

      # `checked/4` is a cast: let it run before the clock moves again.
      BlockDownload.stats(bd)
    end

    lose.(3)
    Exnode.Clock.advance(clock, 11)
    lose.(3)
    refute_receive {:slow_disconnected, _}, 100

    # A fourth loss within the window evicts it.
    lose.(1)
    assert_receive {:slow_disconnected, :block_stalling}, 1_000
  end

  test "set_held_bytes counts downstream-held bytes against max_bytes" do
    {idx, entries} = chain(200)
    {:ok, headers} = StubHeaders.start_link(idx)
    {:ok, chain} = StubChain.start_link({self(), hd(entries), MapSet.new()})

    {:ok, bd} =
      BlockDownload.start_link(
        headers: headers,
        chain: chain,
        params: %{pow_target_spacing: 600},
        max_bytes: 10_000,
        initial_estimate: 1_000
      )

    best = List.last(entries)
    BlockDownload.set_held_bytes(bd, 7_000)

    # 3,000 left: 3 blocks.
    assert heights(entries, BlockDownload.request(bd, sleeper(), best.hash)) == [1, 2, 3]
    assert BlockDownload.request(bd, sleeper(), best.hash) == []

    BlockDownload.set_held_bytes(bd, 0)
    assert length(BlockDownload.request(bd, sleeper(), best.hash)) == 7
  end
end
