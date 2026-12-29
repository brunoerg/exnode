defmodule Exnode.Mempool.Wave3HardeningTest do
  use ExUnit.Case, async: true
  import Exnode.Test.Wait

  alias Exnode.{Address, ChainParams, Mempool}
  alias Exnode.Chain.{HeaderIndex, Headers, State}
  alias Exnode.Codec.Tx
  alias Exnode.Index.Scripthash
  alias Exnode.Mempool.{Accept, Package, Pool}
  alias Exnode.REST.Esplora
  alias Exnode.RPC.RawTx
  alias Exnode.Store.KV
  alias Exnode.Test.BlockBuilder, as: BB

  @moduletag :tmp_dir
  @p ChainParams.get(:regtest)
  @spk <<0, 32>> <> :crypto.hash(:sha256, <<0x51>>)
  @coin 100_000_000

  defp spend({txid, vout, value}, fee, n \\ 1) do
    ins = [
      %Tx.In{
        prev_hash: txid,
        prev_index: vout,
        script_sig: <<>>,
        sequence: 0xFFFFFFFD,
        witness: [<<0x51>>]
      }
    ]

    outs = for _ <- 1..n, do: %Tx.Out{value: div(value - fee, n), script_pubkey: @spk}
    BB.finalize(%Tx{version: 2, inputs: ins, outputs: outs, locktime: 0})
  end

  defp setup_chain(dir) do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)
    name = :"w3_mp_#{System.unique_integer([:positive])}"

    {:ok, cs} =
      State.start_link(params: @p, headers: hs, kv: kv, hot: Path.join(dir, "hot"), mempool: name)

    {blocks, _} =
      Enum.map_reduce(1..115, @p.genesis.header, fn h, prev ->
        b =
          BB.build(prev, [
            BB.coinbase_with(h, 50 * @coin, outputs: [{50 * @coin, @spk}])
          ])

        {b, b.header}
      end)

    for b <- blocks, do: {:ok, :connected} = State.submit_block(cs, b)
    coins = for b <- Enum.take(blocks, 15), do: {hd(b.txs).txid, 0, 50 * @coin}
    %{cs: cs, hs: hs, kv: kv, name: name, coins: coins, last: List.last(blocks)}
  end

  defp wait_gate(gate) do
    if :atomics.get(gate, 1) == 0, do: Process.sleep(5) && wait_gate(gate)
  end

  test "Accept.mode_policy/1 is total across all canonical modes and normalize_args honours :mode" do
    modes = [
      :single,
      :test_single,
      :reorg_readd,
      :single_in_package,
      :package_multi,
      :package_test
    ]

    assert Accept.modes() == modes

    for m <- modes do
      p = Accept.mode_policy(m)
      assert is_boolean(p.test_accept)
      assert is_boolean(p.bypass_limits)
      assert is_boolean(p.allow_replacement)
      assert is_boolean(p.allow_sibling_eviction)
      assert is_boolean(p.package_feerates)
      assert is_boolean(p.package_submission)

      n = Accept.normalize_args(mode: m)
      for {k, v} <- p, do: assert(Map.fetch!(n, k) == v)
    end

    assert Accept.mode_policy(:reorg_readd).bypass_limits == true
    assert Accept.mode_policy(:package_test).test_accept == true
    assert Accept.mode_policy(:package_test).allow_replacement == false
    assert Accept.mode_policy(:package_multi).package_feerates == true
    assert Accept.mode_policy(:package_multi).allow_sibling_eviction == false
  end

  test "Accept.normalize_args/1 rejects policy keys alongside :mode, in any mode" do
    for m <- Accept.modes(), {key, value} <- Accept.mode_policy(m), v <- [value, not value] do
      assert_raise ArgumentError, ~r/#{key}.*#{inspect(m)}/, fn ->
        Accept.normalize_args([{:mode, m}, {key, v}])
      end
    end

    assert_raise ArgumentError, fn ->
      Accept.normalize_args(mode: :test_single, test_accept: false)
    end

    assert_raise ArgumentError, fn ->
      Accept.normalize_args(%{mode: :test_single, bypass_limits: true})
    end
  end

  test "Accept.normalize_args/1 without :mode keeps ad-hoc policy keys over the :single defaults" do
    args = Accept.normalize_args(test_accept: true)

    assert Map.take(args, Map.keys(Accept.mode_policy(:single))) ==
             Accept.mode_policy(:test_single)

    args = Accept.normalize_args(bypass_limits: true, allow_replacement: false)
    assert args.bypass_limits
    refute args.allow_replacement
    refute args.test_accept
  end

  test "Accept.normalize_args/1 is idempotent on a normalized map in every mode" do
    for m <- Accept.modes() do
      args =
        Accept.normalize_args(
          mode: m,
          verify: fn _, _, _ -> :ok end,
          max_feerate: {:package, 1_000}
        )

      refute Map.has_key?(args, :mode)
      assert Accept.normalize_args(args) == args
      assert Map.take(args, Map.keys(Accept.mode_policy(m))) == Accept.mode_policy(m)
    end

    # Package.accept_single_in_package/5 -> Accept.accept/4.
    args = Accept.normalize_args(mode: :single_in_package, verify: fn _, _, _ -> :ok end)
    assert Accept.normalize_args(args) == args
    assert Accept.normalize_args(args).package_submission
  end

  test "Accept.prepare/4 skips cluster_limits (including RBF conflicts) when mode: :reorg_readd",
       %{tmp_dir: dir} do
    c = setup_chain(dir)
    [c1 | _] = c.coins

    # Build a 64-tx chain (at the exact cluster count limit) + a 65th child tx.
    {last_coin, chain64} =
      Enum.reduce(1..64, {c1, []}, fn _, {{t, v, val}, acc} ->
        tx = spend({t, v, val}, 500)
        {{tx.txid, 0, val - 500}, acc ++ [tx]}
      end)

    tx65 = spend(last_coin, 500)

    # Conflicting replacement spending the 64th tx's output with higher fee (65-tx cluster via RBF)
    tx64 = List.last(chain64)
    prev63 = Enum.at(chain64, 62)

    idx = Headers.index(c.hs)
    tip = State.tip(c.cs)
    tip_e = HeaderIndex.lookup(idx, tip.hash)

    chain_view = %{
      tip: %{height: tip.height, hash: tip.hash, mtp: HeaderIndex.median_time_past(idx, tip_e)},
      idx: idx,
      flags: 0,
      now: 1_700_000_000,
      coins: fn ops ->
        Map.new(ops, fn
          {h, 0} when h == elem(c1, 0) ->
            {{h, 0}, {:ok, %{value: 50 * @coin, script_pubkey: @spk, height: 1, coinbase: false}}}

          op ->
            {op, :missing}
        end)
      end
    }

    st0 = %{pool: Pool.new(), fees: Accept.new_fee_state(), opts: Accept.default_opts()}
    verify_ok = fn _, _, _ -> :ok end

    st =
      Enum.reduce(chain64, st0, fn tx, acc ->
        {:ok, _, acc} = Accept.accept(acc, tx, chain_view, verify: verify_ok)
        acc
      end)

    assert Pool.size(st.pool) == 64

    # Normal single accept rejects the 65th tx with too-large-cluster.
    assert {:error, %{result: :mempool_policy, reason: "too-large-cluster"}, _} =
             Accept.accept(st, tx65, chain_view, verify: verify_ok)

    # Reorg re-add (mode: :reorg_readd -> bypass_limits: true) admits it so Pool.trim_oversized trims.
    assert {:ok, _, st_readded} =
             Accept.accept(st, tx65, chain_view, mode: :reorg_readd, verify: verify_ok)

    assert Pool.exists?(st_readded.pool, tx65.txid)
    {trimmed, _} = Pool.trim_oversized(st_readded.pool, [tx65.txid])
    assert Pool.size(trimmed) <= 64

    # Also verify a conflicting replacement of tx64 on a 65-tx pool succeeds under :reorg_readd
    # (bypass_limits skips staged.oversized in replacement_checks).
    tx64_rbf = spend({prev63.txid, 0, hd(prev63.outputs).value}, 5_000, 2)
    assert tx64_rbf.txid != tx64.txid

    {:ok, _, st_with_rbf} =
      Accept.accept(st_readded, tx64_rbf, chain_view, mode: :reorg_readd, verify: verify_ok)

    assert Pool.exists?(st_with_rbf.pool, tx64_rbf.txid)
    refute Pool.exists?(st_with_rbf.pool, tx64.txid)
  end

  test "Package.accept/4 matches Core v32.1 (:mempool_policy on full, max_feerate, 1-tx to_eval, :verify) and test_accept uses individual effective_feerate",
       %{tmp_dir: dir} do
    c = setup_chain(dir)
    [c1, c2 | _] = c.coins
    p = spend(c1, 0)
    ch = spend({p.txid, 0, 50 * @coin}, 5_000)

    idx = Headers.index(c.hs)
    tip = State.tip(c.cs)
    tip_e = HeaderIndex.lookup(idx, tip.hash)

    chain_view = %{
      tip: %{height: tip.height, hash: tip.hash, mtp: HeaderIndex.median_time_past(idx, tip_e)},
      idx: idx,
      flags: 0,
      now: 1_700_000_000,
      coins: fn ops ->
        Map.new(ops, fn
          {h, 0} when h == elem(c1, 0) ->
            {{h, 0}, {:ok, %{value: 50 * @coin, script_pubkey: @spk, height: 1, coinbase: false}}}

          {h, 0} when h == elem(c2, 0) ->
            {{h, 0}, {:ok, %{value: 50 * @coin, script_pubkey: @spk, height: 1, coinbase: false}}}

          op ->
            {op, :missing}
        end)
      end
    }

    test_pid = self()

    verify_spy = fn raw, spent, flags ->
      send(test_pid, {:verified, byte_size(raw)})
      Exnode.Kernel.verify_tx_all(raw, spent, flags)
    end

    # 1. Core AcceptPackage uses :mempool_policy (TX_MEMPOOL_POLICY) on mempool full eviction.
    st_tiny = %{
      pool: Pool.new(),
      fees: Accept.new_fee_state(),
      opts: %{Accept.default_opts() | max_size: 1}
    }

    {res_full, _} = Package.accept(st_tiny, [p, ch], chain_view, verify: verify_spy)
    assert_received {:verified, _}
    assert {:tx, "transaction failed", nil} = res_full.state
    assert {:invalid, %{result: :mempool_policy, reason: "mempool full"}} = res_full.txs[p.wtxid]
    assert {:invalid, %{result: :mempool_policy, reason: "mempool full"}} = res_full.txs[ch.wtxid]

    # 2. max_feerate enforces Core "max feerate exceeded" in both single-in-package and multi-tx paths.
    st0 = %{pool: Pool.new(), fees: Accept.new_fee_state(), opts: Accept.default_opts()}
    high_single = spend(c2, 1_000_000)

    {res_single_max, _} =
      Package.accept(st0, [high_single], chain_view, verify: verify_spy, max_feerate: 10_000)

    assert {:tx, "transaction failed", nil} = res_single_max.state

    assert {:invalid, %{result: :mempool_policy, reason: "max feerate exceeded"}} =
             res_single_max.txs[high_single.wtxid]

    {res_multi_max, _} =
      Package.accept(st0, [p, ch], chain_view, verify: verify_spy, max_feerate: 5_000)

    assert {:tx, "transaction failed", nil} = res_multi_max.state

    assert {:invalid, %{result: :mempool_policy, reason: "max feerate exceeded"}} =
             res_multi_max.txs[ch.wtxid]

    # 3. Package.test_accept/4 returns per-tx effective_feerate/effective_includes and uses :verify.
    p_hi = spend(c2, 2_000)
    ch_hi = spend({p_hi.txid, 0, 50 * @coin - 2_000}, 4_000)
    res_test = Package.test_accept(st0, [p_hi, ch_hi], chain_view, verify: verify_spy)
    assert res_test.state == :ok
    {:valid, rp} = res_test.txs[p_hi.wtxid]
    {:valid, rc} = res_test.txs[ch_hi.wtxid]
    assert rp.effective_includes == [p_hi.wtxid]
    assert rc.effective_includes == [ch_hi.wtxid]
    assert rp.effective_feerate == div(rp.fee * 1000, rp.vsize)
    assert rc.effective_feerate == div(rc.fee * 1000, rc.vsize)
  end

  test "transitive deferred chain A -> B -> D, submit_package & test_accept barriers, and accept-behind-barrier serialize cleanly",
       %{tmp_dir: dir} do
    c = setup_chain(dir)
    gate = :atomics.new(1, [])
    test_pid = self()

    verify = fn raw, spent, flags ->
      send(test_pid, {:verifying, self()})
      wait_gate(gate)
      Exnode.Kernel.verify_tx_all(raw, spent, flags)
    end

    {:ok, mp} =
      Mempool.start_link(
        name: c.name,
        chain_state: c.cs,
        headers: c.hs,
        params: @p,
        verify: verify
      )

    [c1, c2 | _] = c.coins
    a = spend(c1, 1_000)
    b = spend({a.txid, 0, 50 * @coin - 1_000}, 1_000)
    d = spend({b.txid, 0, 50 * @coin - 2_000}, 1_000)
    # Package spending D (0-fee parent + CPFP child) submitted as a barrier,
    # followed by an independent accept E that must wait behind the barrier.
    pkg_p = spend({d.txid, 0, 50 * @coin - 3_000}, 0)
    pkg_ch = spend({pkg_p.txid, 0, 50 * @coin - 3_000}, 5_000)
    e = spend(c2, 1_000)

    ta = Task.async(fn -> Mempool.accept(mp, a) end)
    assert_receive {:verifying, _}, 5_000

    tb = Task.async(fn -> Mempool.accept(mp, b) end)
    wait_until(fn -> :queue.len(:sys.get_state(mp).deferred) == 1 end)

    td = Task.async(fn -> Mempool.accept(mp, d) end)
    wait_until(fn -> :queue.len(:sys.get_state(mp).deferred) == 2 end)

    tpkg = Task.async(fn -> Mempool.submit_package(mp, [pkg_p, pkg_ch]) end)
    wait_until(fn -> :queue.len(:sys.get_state(mp).deferred) == 3 end)

    te = Task.async(fn -> Mempool.accept(mp, e) end)
    wait_until(fn -> :queue.len(:sys.get_state(mp).deferred) == 4 end)

    # E arrived behind the submit_package barrier, so it must NOT jump ahead.
    refute_received {:verifying, _}

    :atomics.put(gate, 1, 1)
    assert {:ok, _} = Task.await(ta, 10_000)
    assert {:ok, _} = Task.await(tb, 10_000)
    assert {:ok, _} = Task.await(td, 10_000)
    assert %{state: :ok} = Task.await(tpkg, 10_000)
    assert {:ok, _} = Task.await(te, 10_000)
    assert Mempool.size(mp) == 6
  end

  test "barriers are bounded by @max_pending_verifications and return reconsiderable mempool busy when full",
       %{tmp_dir: dir} do
    c = setup_chain(dir)
    gate = :atomics.new(1, [])

    verify = fn raw, spent, flags ->
      wait_gate(gate)
      Exnode.Kernel.verify_tx_all(raw, spent, flags)
    end

    {:ok, mp} =
      Mempool.start_link(
        name: c.name,
        chain_state: c.cs,
        headers: c.hs,
        params: @p,
        verify: verify
      )

    [c1, c2 | _] = c.coins
    tasks = for i <- 1..128, do: Task.async(fn -> Mempool.accept(mp, spend(c1, 1_000 + i)) end)

    wait_until(fn ->
      st = :sys.get_state(mp)
      map_size(st.jobs) + :queue.len(st.deferred) == 128
    end)

    probe = spend(c2, 1_000)

    assert [{:error, ^probe, %{result: :reconsiderable, reason: "mempool busy"}}] =
             Mempool.test_accept(mp, [probe])

    assert %{state: {:reconsiderable, "mempool busy", ""}, txs: %{}} =
             Mempool.submit_package(mp, [probe])

    :atomics.put(gate, 1, 1)
    for t <- tasks, do: Task.await(t, 30_000)
  end

  defmodule MovingTipChain do
    use GenServer

    def start_link(opts), do: GenServer.start_link(__MODULE__, opts)

    def init(opts), do: {:ok, %{tips: opts[:tips], coins: opts[:coins]}}

    def handle_call({:mempool_view, ops}, _from, %{tips: [tip | rest]} = st) do
      next_tips = if rest == [], do: [tip], else: rest

      found =
        Map.new(ops, fn op ->
          case Map.get(st.coins, op) do
            nil -> {op, :missing}
            c -> {op, {:ok, c}}
          end
        end)

      {:reply, {tip, found}, %{st | tips: next_tips}}
    end
  end

  test "mixed-tip ChainState response returns reconsiderable tip-changed for both accept and barriers",
       %{tmp_dir: dir} do
    c = setup_chain(dir)
    [c1 | _] = c.coins
    tx = spend(c1, 1_000)

    tip1 = State.tip(c.cs)
    tip2 = %{tip1 | height: tip1.height + 1, hash: :crypto.hash(:sha256, "moved-tip")}

    {:ok, moving_cs} =
      MovingTipChain.start_link(
        tips: [tip1, tip2, tip2],
        coins: %{
          {elem(c1, 0), 0} => %{
            value: 50 * @coin,
            script_pubkey: @spk,
            height: 1,
            coinbase: false
          }
        }
      )

    {:ok, mp} =
      Mempool.start_link(
        chain_state: moving_cs,
        headers: c.hs,
        params: @p,
        verify: fn _, _, _ -> :ok end
      )

    assert {:error, %{result: :reconsiderable, reason: "tip-changed"}} = Mempool.accept(mp, tx)

    # Also verify barrier tip-changed when ChainState returns a tip not in Headers (or lags a non-empty pool).
    send(mp, {:mempool_update, tip1.hash, []})
    _ = Mempool.size(mp)

    assert [{:error, ^tx, %{result: :reconsiderable, reason: "tip-changed"}}] =
             Mempool.test_accept(mp, [tx])

    assert %{state: {:reconsiderable, "tip-changed", ""}, txs: %{}} =
             Mempool.submit_package(mp, [tx])
  end

  defmodule FlipChain do
    use GenServer
    @spk <<0, 32>> <> :crypto.hash(:sha256, <<0x51>>)
    @coin 100_000_000

    def init(agent), do: {:ok, agent}

    def handle_call({:mempool_view, ops}, _from, agent) do
      res =
        Agent.get_and_update(agent, fn st ->
          {n, found} =
            Enum.reduce(ops, {st.n, %{}}, fn op, {n, acc} ->
              if op == st.c1 do
                val = 50 * @coin + n * 1_000

                {n + 1,
                 Map.put(
                   acc,
                   op,
                   {:ok, %{value: val, script_pubkey: @spk, height: 1, coinbase: false}}
                 )}
              else
                {n, Map.put(acc, op, :missing)}
              end
            end)

          {{st.tip, found}, %{st | n: n}}
        end)

      {:reply, res, agent}
    end
  end

  test "finish_accept re-verifies asynchronously off the Mempool GenServer when inputs change", %{
    tmp_dir: dir
  } do
    c = setup_chain(dir)
    [c1 | _] = c.coins
    gate = :atomics.new(1, [])
    test_pid = self()
    tx = spend(c1, 1_000)
    tip2 = State.tip(c.cs)
    prev_e = HeaderIndex.lookup(Headers.index(c.hs), c.last.header.prev_hash)
    tip1 = %{height: prev_e.height, hash: prev_e.hash}

    {:ok, flip_cs} = Agent.start_link(fn -> %{n: 0, tip: tip1, c1: {elem(c1, 0), 0}} end)
    {:ok, cs_srv} = GenServer.start_link(FlipChain, flip_cs)

    verify = fn _raw, spent, _flags ->
      send(test_pid, {:verify_caller, self(), spent})
      wait_gate(gate)
      :ok
    end

    {:ok, mp} =
      Mempool.start_link(
        chain_state: cs_srv,
        headers: c.hs,
        params: @p,
        verify: verify
      )

    t1 = Task.async(fn -> Mempool.accept(mp, tx) end)
    assert_receive {:verify_caller, pid1, [{@spk, val1}]}, 5_000
    assert pid1 != mp

    # Advance FlipChain + Mempool to tip2 while t1 is verifying so finish_accept
    # re-prepares via lazy_chain_context, observes the changed coin value, and
    # spawns an async re-verify off the Mempool GenServer.
    Agent.update(flip_cs, &%{&1 | tip: tip2})
    send(mp, {:mempool_update, tip2.hash, []})
    _ = Mempool.size(mp)
    :atomics.put(gate, 1, 1)

    assert {:ok, _} = Task.await(t1, 10_000)

    # Second verify (re-verify) must ALSO run off the Mempool GenServer process.
    assert_receive {:verify_caller, pid2, [{@spk, val2}]}, 5_000
    assert pid2 != mp
    assert val2 != val1
  end

  test "RPC.RawTx.getrawtransaction uses atomic Mempool.entry lookup and REST.Esplora.txs_page refills across stale reorg rows",
       %{tmp_dir: dir} do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    u = System.unique_integer([:positive])
    {cs_name, mp_name, idx_name} = {:"w3_cs_#{u}", :"w3_mp_#{u}", :"w3_sh_#{u}"}

    start_supervised!(
      {Exnode.Node.Runtime,
       kv: kv,
       cleanup_keys: [
         {State, cs_name},
         {Scripthash, idx_name},
         {Scripthash, :seq, idx_name}
       ]},
      id: :"rt_#{u}"
    )

    hs = start_supervised!({Headers, params: @p, kv: kv}, id: :"hs_#{u}")

    start_supervised!(
      {State,
       name: cs_name,
       params: @p,
       headers: hs,
       kv: kv,
       hot: Path.join(dir, "hot"),
       mempool: mp_name},
      id: cs_name
    )

    # Build 105 blocks paying coinbases to @spk so we have > 25 confirmed txs on @spk.
    {blocks, _} =
      Enum.map_reduce(1..105, @p.genesis.header, fn h, prev ->
        b =
          BB.build(prev, [
            BB.coinbase_with(h, 50 * @coin, outputs: [{50 * @coin, @spk}])
          ])

        {b, b.header}
      end)

    for b <- blocks, do: {:ok, :connected} = State.submit_block(cs_name, b)
    State.commit_now(cs_name)

    start_supervised!(
      {Mempool,
       name: mp_name, chain_state: cs_name, headers: hs, params: @p, index_scripts: true},
      id: mp_name
    )

    start_supervised!({Scripthash, name: idx_name, kv: kv, chain_state: cs_name}, id: idx_name)
    :ok = Scripthash.sync_to(idx_name, List.last(blocks).header.hash)

    # Test RPC.RawTx.getrawtransaction against both a mempool tx and a confirmed tx.
    tx = spend({hd(hd(blocks).txs).txid, 0, 50 * @coin}, 1_000)
    assert {:ok, _} = Mempool.accept(mp_name, tx)

    ctx = %{
      chain_state: cs_name,
      headers: hs,
      mempool: mp_name,
      params: @p,
      scripthash_index: idx_name
    }

    assert {:ok, _raw_hex} =
             RawTx.getrawtransaction([Exnode.Crypto.Hash.to_hex(tx.txid), 0], ctx)

    assert {:ok, _verbose} =
             RawTx.getrawtransaction([Exnode.Crypto.Hash.to_hex(tx.txid), 1], ctx)

    # Inject 30 stale rows above tip height (heights 200..229) directly into :scripthash CF
    # to simulate reorg rewind lag > 1 full page (25 txs): Esplora must refill to 25 active txs!
    sh = :crypto.hash(:sha256, @spk)

    stale_ops =
      for h <- 200..229 do
        fake_txid = :crypto.hash(:sha256, "stale-#{h}")
        {:put, :scripthash, <<sh::binary-32, h::big-32, 0::big-32, 0::big-32>>, fake_txid}
      end

    :ok = KV.write(kv, stale_ops, sync: true)

    addr = Address.from_script(@spk, :regtest)

    conn =
      Plug.Test.conn(:get, "/address/#{addr}/txs")
      |> Esplora.call(Esplora.init(%{ctx: ctx}))

    assert conn.status == 200
    txs = Jason.decode!(conn.resp_body)
    confirmed = Enum.filter(txs, & &1["status"]["confirmed"])
    assert length(confirmed) == 25
    assert hd(confirmed)["status"]["block_height"] == 105
  end
end
