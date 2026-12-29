# Random-operation driver for BlockDownload. Usage: mix run ... driver.exs <hedge|nohedge> <cancel|nocancel> [seqs] [ops]
alias Exnode.Chain.HeaderIndex
alias Exnode.Clock
alias Exnode.P2P.BlockDownload, as: BD
Logger.configure(level: :error)
[hedge, cancel | rest] = System.argv()
[seqs, ops] = case rest do [s, o] -> [String.to_integer(s), String.to_integer(o)]; _ -> [1000, 40] end
hedge? = hedge == "hedge"; cancel? = cancel == "cancel"

defmodule Stub do
  use GenServer
  def init(s), do: {:ok, s}
  def handle_call(:index, _, s), do: {:reply, s, s}
  def handle_call(:tip, _, {t, _} = s), do: {:reply, t, s}
  def handle_call({:have_many, hs}, _, {_, have} = s), do: {:reply, MapSet.intersection(have, MapSet.new(hs)), s}
  def handle_call({:have, h}, _, {t, have}), do: {:reply, :ok, {t, MapSet.put(have, h)}}
end
{idx, es} =
  Enum.reduce(0..30, {HeaderIndex.new(), []}, fn h, {idx, acc} ->
    prev = List.first(acc)
    hdr = %Exnode.Codec.Header{version: 1, prev_hash: (prev && prev.hash) || <<0::256>>, merkle_root: <<h::256>>,
      time: h, bits: 0x207FFFFF, nonce: 0, hash: :crypto.hash(:sha256, <<h::32>>), raw: <<h::32>>}
    e = HeaderIndex.make_entry(hdr, prev)
    {HeaderIndex.insert(idx, e), [e | acc]}
  end)
best = hd(es).hash
hashes = es |> Enum.reverse() |> tl() |> Enum.take(12) |> Enum.map(& &1.hash) |> List.to_tuple()
{:ok, hs} = GenServer.start(Stub, idx)
spawn_peer = fn -> spawn(fn -> Process.sleep(:infinity) end) end

group = fn m, key -> Enum.reduce(m, %{}, fn {h, r}, a -> if r.state == key, do: Map.update(a, r.peer, MapSet.new([h]), &MapSet.put(&1, h)), else: a end) end
nonempty = fn m -> Map.reject(m, fn {_, s} -> MapSet.size(s) == 0 end) end
check = fn s ->
  sum = Enum.sum(for {_, r} <- s.in_flight, do: r.bytes) + Enum.sum(for {_, m} <- s.hedged, {_, b} <- m, do: b)
  mirror = for {h, m} <- s.hedged, {p, _} <- m, reduce: %{}, do: (a -> Map.update(a, p, MapSet.new([h]), &MapSet.put(&1, h)))
  [bytes: s.bytes == sum,
   stalling: Enum.all?(s.stalling_since, fn {p, _} -> Enum.any?(s.in_flight, fn {_, r} -> r.peer == p and r.state == :requested end) end),
   per_peer: nonempty.(s.per_peer) == group.(s.in_flight, :requested),
   checking: nonempty.(s.checking) == group.(s.in_flight, :checking),
   hedging: nonempty.(s.hedging) == mirror,
   hedged_only_requested: Enum.all?(s.hedged, fn {h, _} -> match?(%{state: :requested}, s.in_flight[h]) end)]
end

t0 = System.monotonic_time(:millisecond)
res =
  1..seqs
  |> Task.async_stream(fn seed ->
    :rand.seed(:exsss, {seed, 42, 7})
    c = Clock.new(); Clock.advance(c, 0)
    {:ok, ch} = GenServer.start(Stub, {List.last(es), MapSet.new()})
    max_bytes = 6_000
    {:ok, bd} = BD.start_link(headers: hs, chain: ch, params: %{pow_target_spacing: 600}, clock: c, window: 8, max_per_peer: 3,
      max_bytes: max_bytes, initial_estimate: 1_000, hedge_after_ms: if(hedge?, do: 1_000))
    peers = for i <- 0..4, into: %{}, do: {i, spawn_peer.()}
    names = [:request, :request, :request, :request, :mark, :received, :received, :rebuilt, :checked, :checked, :held, :exit, :tick, :tick] ++ if(cancel?, do: [:cancel, :cancel], else: [])
    {_, _, acc} =
      Enum.reduce(1..ops, {peers, %{}, %{viol: %{}, max_over: 0, cnt: %{}}}, fn _, {peers, bad, acc} ->
        op = Enum.random(names); i = Enum.random(0..4); p = peers[i]
        s0 = :sys.get_state(bd)
        mine = fn st -> for {h, r} <- s0.in_flight, r.state == st, do: {r.peer, h} end
        # Mostly pick a live (peer, hash) pair so ops hit their main branch; else a random one.
        pick = fn st -> case mine.(st) do [] -> {p, elem(hashes, Enum.random(0..11))}; l -> if :rand.uniform() < 0.8, do: Enum.random(l), else: {p, elem(hashes, Enum.random(0..11))} end end
        rh = elem(hashes, Enum.random(0..11))
        size = Enum.random(1..4_000)
        peers =
          case op do
            :request -> BD.request(bd, p, best); peers
            :mark -> BD.mark(bd, p, rh); peers
            :received -> {q, h} = pick.(:requested); BD.received(bd, q, h, Enum.random([nil, size])); peers
            :rebuilt -> BD.rebuilt(bd, p, rh, size); peers
            :checked ->
              {q, h} = pick.(Enum.random([:checking, :requested])); ok = :rand.uniform() < 0.7
              if ok, do: GenServer.call(ch, {:have, h})
              BD.checked(bd, q, h, ok); peers
            :cancel -> {q, h} = pick.(:requested); BD.cancel(bd, q, h); peers
            :held -> BD.set_held_bytes(bd, Enum.random([0, 500, 3_000])); peers
            :tick -> Clock.advance(c, Enum.random([0, 1, 1, 2, 3, 700])); Clock.tick(bd); peers
            :exit ->
              ref = Process.monitor(p); Process.exit(p, :kill); receive do {:DOWN, ^ref, _, _, _} -> :ok end
              Map.put(peers, i, spawn_peer.())
          end
        s = :sys.get_state(bd)
        r = check.(s)
        # Count the op that moved each check from OK to violated.
        acc = Enum.reduce(r, acc, fn {k, ok}, a -> if not ok and Map.get(bad, k, true), do: %{a | viol: Map.update(a.viol, {k, op}, 1, &(&1 + 1))}, else: a end)
        acc = %{acc | max_over: max(acc.max_over, s.bytes - max_bytes), cnt: Map.update(acc.cnt, op, 1, &(&1 + 1))}
        {peers, Map.new(r), acc}
      end)
    st = BD.stats(bd)
    GenServer.stop(bd); GenServer.stop(ch); for {_, q} <- peers, do: Process.exit(q, :kill)
    Map.merge(acc, %{stats: Map.take(st, [:stallers, :hedged, :hedge_evicted, :timeouts, :released_delivered, :rebuilt, :budget_gated])})
  end, max_concurrency: 2, timeout: 60_000)
  |> Enum.reduce(%{viol: %{}, max_over: 0, cnt: %{}, stats: %{}, seqs_bad: 0}, fn {:ok, a}, r ->
    m = fn x, y -> Map.merge(x, y, fn _, u, v -> u + v end) end
    %{viol: m.(r.viol, a.viol), max_over: max(r.max_over, a.max_over), cnt: m.(r.cnt, a.cnt), stats: m.(r.stats, a.stats), seqs_bad: r.seqs_bad + if(a.viol == %{}, do: 0, else: 1)}
  end)
IO.inspect(res, label: "driver #{hedge} #{cancel} #{seqs}x#{ops} #{System.monotonic_time(:millisecond) - t0}ms", limit: :infinity, width: 160)
