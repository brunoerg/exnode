defmodule Exnode.ScriptEngineTest do
  use ExUnit.Case, async: false

  alias Exnode.{ChainParams, Kernel, Mempool, ScriptEngine}
  alias Exnode.Mempool.Accept
  alias Exnode.Chain.{Headers, State}
  alias Exnode.Codec.Block
  alias Exnode.Store.KV
  alias Exnode.Test.{BlockBuilder, Node, SpendChain}
  alias Exnode.Validation.{Connect, ScriptExec, Scripts, Signet}

  @moduletag :tmp_dir
  @p ChainParams.get(:regtest)
  @signet_p ChainParams.get(:signet)
  @signet_chain Path.expand("../fixtures/signet/blocks1-100.bin", __DIR__)

  defmodule RecordingEngine do
    @behaviour Exnode.ScriptEngine

    @impl true
    def verify_tx(raw, spent, flags) do
      record({:verify_tx, raw, spent, flags})
      Kernel.verify_tx(raw, spent, flags)
    end

    @impl true
    def verify_tx_all(raw, spent, flags) do
      record({:verify_tx_all, raw, spent, flags})
      Kernel.verify_tx_all(raw, spent, flags)
    end

    defp record(call) do
      if pid = Process.get(:script_engine_test_pid) || :persistent_term.get(__MODULE__, nil) do
        send(pid, {:engine_call, call})
      end
    end
  end

  defmodule RejectAllEngine do
    @behaviour Exnode.ScriptEngine

    @impl true
    def verify_tx(_raw, spent, _flags) do
      {:ok, List.duplicate(:invalid, length(spent))}
    end

    @impl true
    def verify_tx_all(raw, spent, flags) do
      raw |> verify_tx(spent, flags) |> ScriptEngine.fold_results()
    end
  end

  defmodule LocalErrorEngine do
    @behaviour Exnode.ScriptEngine

    @impl true
    def verify_tx(_raw, _spent, _flags), do: {:error, :engine_unavailable}

    @impl true
    def verify_tx_all(raw, spent, flags) do
      raw |> verify_tx(spent, flags) |> ScriptEngine.fold_results()
    end
  end

  # No verify_tx_range_all/5: exercises the verify_tx_all/3 fallback in
  # ScriptEngine.verify_tx_range_all/6.
  defmodule FallbackEngine do
    @behaviour Exnode.ScriptEngine

    @impl true
    def verify_tx(_raw, spent, _flags), do: {:ok, List.duplicate(:ok, length(spent))}

    @impl true
    def verify_tx_all(raw, spent, flags) do
      record({:verify_tx_all, byte_size(raw), length(spent), flags})
      raw |> verify_tx(spent, flags) |> ScriptEngine.fold_results()
    end

    defp record(call) do
      if pid = :persistent_term.get(__MODULE__, nil), do: send(pid, {:engine_call, call})
    end
  end

  # Implements the optional verify_tx_range_all/5 callback.
  defmodule RangeEngine do
    @behaviour Exnode.ScriptEngine

    @impl true
    def verify_tx(_raw, spent, _flags), do: {:ok, List.duplicate(:ok, length(spent))}

    @impl true
    def verify_tx_all(raw, spent, flags) do
      record({:verify_tx_all, byte_size(raw), length(spent), flags})
      raw |> verify_tx(spent, flags) |> ScriptEngine.fold_results()
    end

    @impl true
    def verify_tx_range_all(raw, _spent, flags, start_idx, count) do
      record({:verify_tx_range_all, byte_size(raw), start_idx, count, flags})

      {:ok, List.duplicate(:ok, count)}
      |> ScriptEngine.fold_results(start_idx)
    end

    defp record(call) do
      if pid = :persistent_term.get(__MODULE__, nil), do: send(pid, {:engine_call, call})
    end
  end

  defmodule UnavailableEngine do
    @moduledoc false
    @behaviour Exnode.ScriptEngine

    @impl true
    def available?, do: false

    @impl true
    def verify_tx(_, _, _), do: raise("not available")

    @impl true
    def verify_tx_all(_, _, _), do: raise("not available")
  end

  setup do
    prev = Application.get_env(:exnode, :script_engine)
    :persistent_term.put(RecordingEngine, self())

    on_exit(fn ->
      :persistent_term.erase(RecordingEngine)

      if prev == nil do
        Application.delete_env(:exnode, :script_engine)
      else
        Application.put_env(:exnode, :script_engine, prev)
      end
    end)

    :ok
  end

  defp drain_calls(acc \\ []) do
    receive do
      {:engine_call, call} -> drain_calls([call | acc])
    after
      0 -> Enum.reverse(acc)
    end
  end

  test "default engine is Exnode.Kernel and fold_results matches verify_tx_all semantics" do
    assert ScriptEngine.default() == Exnode.Kernel
    assert ScriptEngine.fold_results({:ok, [:ok, :ok]}) == :ok
    assert ScriptEngine.fold_results({:ok, [:ok, :invalid, :ok]}) == {:error, {1, :invalid}}

    assert ScriptEngine.fold_results({:ok, [:ok, {:error, :bad_status}]}) ==
             {:error, {1, {:error, :bad_status}}}

    assert ScriptEngine.fold_results({:error, :bad_tx}) == {:error, :bad_tx}
  end

  test "application config :script_engine sets the fallback engine" do
    Application.put_env(:exnode, :script_engine, RecordingEngine)
    assert ScriptEngine.default() == RecordingEngine

    Application.put_env(:exnode, :script_engine, nil)
    assert ScriptEngine.default() == Kernel
  end

  defp sample_tx_and_spent do
    coin = {<<1::256>>, 0, 50 * 100_000_000, SpendChain.spk()}
    tx = SpendChain.spend([coin], [{50 * 100_000_000 - 1_000, SpendChain.spk()}])
    {tx.raw, [{SpendChain.spk(), 50 * 100_000_000}]}
  end

  test "Scripts.check_chunk/3 and Scripts.verify_all/3 dispatch to custom engine" do
    {raw, spent} = sample_tx_and_spent()
    flags = Kernel.flags_all()

    assert :ok = Scripts.check_chunk([{raw, spent}], flags, RecordingEngine)
    assert [{:verify_tx_all, ^raw, ^spent, ^flags}] = drain_calls()

    assert {:invalid, "block-script-verify-flag-failed"} =
             Scripts.check_chunk([{raw, spent}], flags, RejectAllEngine)

    assert {:local, {:kernel_api, :engine_unavailable}} =
             Scripts.check_chunk([{raw, spent}], flags, LocalErrorEngine)

    assert :ok = Scripts.verify_all([{raw, spent}], flags, RecordingEngine)
    assert [{:verify_tx_all, ^raw, ^spent, ^flags}] = drain_calls()

    assert {:error, {:consensus, "block-script-verify-flag-failed"}} =
             Scripts.verify_all([{raw, spent}], flags, RejectAllEngine)

    assert_raise Scripts.LocalError, fn ->
      Scripts.verify_all([{raw, spent}], flags, LocalErrorEngine)
    end
  end

  test "fold_results/2 keeps absolute input indexes for range slices" do
    assert ScriptEngine.fold_results({:ok, [:ok, :ok]}, 5) == :ok
    assert ScriptEngine.fold_results({:ok, [:ok, :invalid]}, 5) == {:error, {6, :invalid}}
    assert ScriptEngine.fold_results({:error, :bad_tx}, 5) == {:error, :bad_tx}
  end

  test "verify_fun/1 resolves :verify, :script_engine, or the default, and rejects both" do
    fun = fn _, _, _ -> :ok end
    assert ScriptEngine.verify_fun(verify: fun) == fun
    assert ScriptEngine.verify_fun([]) == Function.capture(Exnode.Kernel, :verify_tx_all, 3)

    assert ScriptEngine.verify_fun(script_engine: RecordingEngine) ==
             Function.capture(RecordingEngine, :verify_tx_all, 3)

    assert_raise ArgumentError, ~r/either :verify or :script_engine/, fn ->
      ScriptEngine.verify_fun(verify: fun, script_engine: RecordingEngine)
    end

    assert ScriptEngine.verify_fun(verify: fun, script_engine: nil) == fun
    assert ScriptEngine.verify_fun(verify: nil, script_engine: nil) == ScriptEngine.verify_fun([])
  end

  test "Accept normalization consumes verification options and is idempotent" do
    args = Accept.normalize_args(mode: :single, script_engine: RecordingEngine)

    refute Map.has_key?(args, :script_engine)
    assert args.verify == Function.capture(RecordingEngine, :verify_tx_all, 3)
    assert Accept.normalize_args(Map.to_list(args)) == args

    explicit =
      Accept.normalize_args(mode: :single, verify: fn _, _, _ -> :ok end, script_engine: nil)

    assert explicit.verify.(<<>>, [], 0) == :ok
    refute Map.has_key?(explicit, :script_engine)
    assert Accept.normalize_args(Map.to_list(explicit)) == explicit
  end

  test "verify_all/3 uses range slices only when the optional callback is available" do
    :persistent_term.put(FallbackEngine, self())
    :persistent_term.put(RangeEngine, self())

    on_exit(fn ->
      :persistent_term.erase(FallbackEngine)
      :persistent_term.erase(RangeEngine)
    end)

    # 200 inputs > @split_tx_inputs (128): chunk_checks splits into slices of
    # @target_inputs (64) -> {raw, spent, 0, 64}, {64, 64}, {128, 64}, {192, 8}.
    # The raw bytes are never parsed by these engines, so a dummy binary is fine.
    raw = <<0xDE, 0xAD, 0xBE, 0xEF>>
    spent = List.duplicate({<<0x51>>, 2_000}, 200)

    assert :ok = Scripts.verify_all([{raw, spent}], 0, RangeEngine)

    # Task.async_stream runs unordered, so compare as a set.
    assert drain_calls() |> Enum.sort() ==
             Enum.sort([
               {:verify_tx_range_all, 4, 0, 64, 0},
               {:verify_tx_range_all, 4, 64, 64, 0},
               {:verify_tx_range_all, 4, 128, 64, 0},
               {:verify_tx_range_all, 4, 192, 8, 0}
             ])

    assert [[{^raw, ^spent}]] = Scripts.chunk_checks([{raw, spent}], engine: FallbackEngine)
    assert :ok = Scripts.verify_all([{raw, spent}], 0, FallbackEngine)

    assert [{:verify_tx_all, 4, 200, 0}] = drain_calls()
  end

  test "range fallback preserves failure classification without duplicating work" do
    raw = <<>>
    spent = List.duplicate({<<0x51>>, 0}, 200)

    assert {:error, {:consensus, "block-script-verify-flag-failed"}} =
             Scripts.verify_all([{raw, spent}], 0, RejectAllEngine)

    assert_raise Scripts.LocalError, ~r/engine_unavailable/, fn ->
      Scripts.verify_all([{raw, spent}], 0, LocalErrorEngine)
    end

    # Direct explicit range dispatch remains supported, but verifies the whole tx.
    assert {:error, {0, :invalid}} =
             ScriptEngine.verify_tx_range_all(RejectAllEngine, raw, spent, 0, 64, 64)
  end

  test "explicit threshold overrides retain their previous chunking semantics" do
    raw = <<>>
    spent = List.duplicate({<<0x51>>, 0}, 4)

    opts = [engine: FallbackEngine, split_threshold: 1, target_inputs: 1]

    assert Scripts.chunk_checks([{raw, spent}], opts) ==
             for(start <- 0..3, do: [{raw, spent, start, 1}])

    small_spent = Enum.take(spent, 2)

    assert [[{^raw, ^small_spent}]] =
             Scripts.chunk_checks([{raw, small_spent}], engine: FallbackEngine)

    Application.put_env(:exnode, :script_engine, RangeEngine)
    large_spent = List.duplicate(hd(spent), 200)
    assert four_jobs = Scripts.chunk_checks([{raw, large_spent}], engine: nil)
    assert length(four_jobs) == 4
    assert Enum.all?(four_jobs, &match?([{_, _, _, _}], &1))

    assert four_jobs == Scripts.chunk_checks([{raw, large_spent}])
  end

  test "ScriptExec routes both block chunks and mempool verify/4 through :engine" do
    {raw, spent} = sample_tx_and_spent()
    flags = Kernel.flags_all()

    exec = start_supervised!({ScriptExec, workers: 1, engine: RecordingEngine})

    assert :ok = ScriptExec.verify(exec, raw, spent, flags)
    assert [{:verify_tx_all, ^raw, ^spent, ^flags}] = drain_calls()

    ScriptExec.submit(exec, [
      %{tag: :c1, group: :g1, prio: 0, checks: [{raw, spent}], flags: flags}
    ])

    assert_receive {:script_exec, :c1, :ok, %{txs: 1}}, 2_000
    assert [{:verify_tx_all, ^raw, ^spent, ^flags}] = drain_calls()

    reject_exec = start_supervised!({ScriptExec, workers: 1, engine: RejectAllEngine}, id: :rej)
    assert {:error, {0, :invalid}} = ScriptExec.verify(reject_exec, raw, spent, flags)

    ScriptExec.submit(reject_exec, [
      %{tag: :c2, group: :g2, prio: 0, checks: [{raw, spent}], flags: flags}
    ])

    assert_receive {:script_exec, :c2, {:invalid, "block-script-verify-flag-failed"}, %{txs: 1}},
                   2_000
  end

  test "Signet.check/3 accepts a ScriptEngine module as well as a 3-arity fun" do
    [raw | _] = BlockBuilder.read_chain(@signet_chain)
    {:ok, block} = Block.decode_exact(raw)

    assert Signet.check(block, @signet_p, RecordingEngine) == true
    assert [{:verify_tx_all, _raw, _spent, _flags}] = drain_calls()

    assert Signet.check(block, @signet_p, RejectAllEngine) == false

    assert {:local, {:kernel_api, :engine_unavailable}} =
             Signet.check(block, @signet_p, LocalErrorEngine)
  end

  test "Chain.State and Mempool use the configured :script_engine end-to-end", %{tmp_dir: dir} do
    {bs, _} = SpendChain.build(@p.genesis.header, 113)

    # 1. RecordingEngine verifies block spends during Chain.State block connection
    #    and mempool submission.
    {:ok, kv} = KV.open(Path.join(dir, "kv1"))
    hs = start_supervised!({Headers, params: @p, kv: kv}, id: :hs1)

    cs =
      start_supervised!(
        {State,
         params: @p,
         headers: hs,
         kv: kv,
         hot: Path.join(dir, "hot1"),
         script_engine: RecordingEngine},
        id: :cs1
      )

    for b <- bs do
      assert {:ok, _} = Headers.process_headers(hs, [b.header])
      assert {:ok, :connected} = State.submit_block(cs, b)
    end

    # Blocks 111..113 contain 4 non-coinbase spend transactions verified by RecordingEngine.
    block_calls = drain_calls()
    assert length(block_calls) == 4

    # Mempool with :script_engine also dispatches through RecordingEngine.
    mp =
      start_supervised!(
        {Mempool, chain_state: cs, headers: hs, params: @p, script_engine: RecordingEngine},
        id: :mp1
      )

    # Block 111's second output stays unspent after blocks 112 and 113.
    b111 = Enum.at(bs, 110)
    many = Enum.at(b111.txs, 1)
    out1 = Enum.at(many.outputs, 1)

    tx =
      SpendChain.spend(
        [{many.txid, 1, out1.value, out1.script_pubkey}],
        [{out1.value - 1_000, SpendChain.spk()}]
      )

    assert {:ok, _} = Mempool.accept(mp, tx)
    assert length(drain_calls()) == 1

    # 2. RejectAllEngine rejects the first block containing a non-coinbase spend (block 111).
    {:ok, kv2} = KV.open(Path.join(dir, "kv2"))
    hs2 = start_supervised!({Headers, params: @p, kv: kv2}, id: :hs2)

    cs2 =
      start_supervised!(
        {State,
         params: @p,
         headers: hs2,
         kv: kv2,
         hot: Path.join(dir, "hot2"),
         script_engine: RejectAllEngine},
        id: :cs2
      )

    {pre_spend, [first_spend | _]} = Enum.split(bs, 110)

    for b <- pre_spend do
      assert {:ok, _} = Headers.process_headers(hs2, [b.header])
      assert {:ok, :connected} = State.submit_block(cs2, b)
    end

    assert {:ok, _} = Headers.process_headers(hs2, [first_spend.header])

    assert {:error, {:consensus, "block-script-verify-flag-failed"}} =
             State.submit_block(cs2, first_spend)
  end

  test "application-configured engine drives full Node block and mempool verification", %{
    tmp_dir: dir
  } do
    Application.put_env(:exnode, :script_engine, RecordingEngine)

    node_name = :"ScriptEngineConfiguredNode#{System.unique_integer([:positive])}"

    start_supervised!(
      {Exnode.Node,
       name: node_name,
       chain: :regtest,
       datadir: dir,
       connect: [],
       max_outbound_full_relay: 0,
       max_block_relay: 0,
       snapshots: false,
       gc_probe: false}
    )

    n = Exnode.Node.names(node_name)
    {bs, _} = SpendChain.build(@p.genesis.header, 112)
    for b <- bs, do: Node.load_chain(n, [b])

    # No explicit script_engine option: this is Node-level config propagation.
    assert length(drain_calls()) == 2
    b111 = Enum.at(bs, 110)
    many = Enum.at(b111.txs, 1)
    out1 = Enum.at(many.outputs, 1)

    tx =
      SpendChain.spend([{many.txid, 1, out1.value, out1.script_pubkey}], [
        {out1.value - 1_000, SpendChain.spk()}
      ])

    assert {:ok, _} = Mempool.accept(n.mempool, tx)
    assert length(drain_calls()) == 1
  end

  test "a node refuses to start with an engine this build does not have", %{tmp_dir: dir} do
    assert ScriptEngine.available?(Kernel)
    assert ScriptEngine.available?(RecordingEngine)
    refute ScriptEngine.available?(UnavailableEngine)
    refute ScriptEngine.available?(NoSuchEngine)

    assert {:error, {{%ArgumentError{message: msg}, _}, _}} =
             start_supervised(
               {Exnode.Node,
                name: :"UnavailableEngineNode#{System.unique_integer([:positive])}",
                chain: :regtest,
                datadir: dir,
                connect: [],
                script_engine: UnavailableEngine}
             )

    assert msg =~ "UnavailableEngine is not available in this build"
  end

  test "Exnode.Node threads :script_engine to ScriptExec, Chain.State, and Mempool", %{
    tmp_dir: dir
  } do
    u = System.unique_integer([:positive])
    node_name = :"ScriptEngineNode#{u}"

    start_supervised!(
      {Exnode.Node,
       name: node_name,
       chain: :regtest,
       datadir: dir,
       connect: [],
       max_outbound_full_relay: 0,
       max_block_relay: 0,
       snapshots: false,
       gc_probe: false,
       script_engine: RecordingEngine}
    )

    n = Exnode.Node.names(node_name)
    {bs, _} = SpendChain.build(@p.genesis.header, 112)

    for b <- bs do
      assert {:ok, _} = Headers.process_headers(n.headers, [b.header])
      assert {:ok, :connected} = State.submit_block(n.chain_state, b)
    end

    # Block 111 (1 spend) + Block 112 (1 spend) = 2 script verifications.
    assert length(drain_calls()) == 2

    # Mempool on the node goes through ScriptExec -> RecordingEngine.
    b111 = Enum.at(bs, 110)
    many = Enum.at(b111.txs, 1)
    out1 = Enum.at(many.outputs, 1)

    tx =
      SpendChain.spend(
        [{many.txid, 1, out1.value, out1.script_pubkey}],
        [{out1.value - 1_000, SpendChain.spk()}]
      )

    assert {:ok, _} = Mempool.accept(n.mempool, tx)
    assert length(drain_calls()) == 1
  end

  test "Connect.connect_block/6 honors explicit :script_engine option", %{tmp_dir: dir} do
    {bs, _} = SpendChain.build(@p.genesis.header, 111)
    {pre, [spend_block]} = Enum.split(bs, 110)

    {:ok, kv} = KV.open(Path.join(dir, "kv_conn"))
    hs = start_supervised!({Headers, params: @p, kv: kv}, id: :hs_conn)
    a = Exnode.Archive.open(kv, Path.join(dir, "hot_conn"), nil, @p.genesis)

    a =
      Enum.reduce(pre, a, fn b, acc ->
        {:ok, _} = Headers.process_headers(hs, [b.header])
        idx = Headers.index(hs)
        entry = Exnode.Chain.HeaderIndex.lookup(idx, b.header.hash)
        {:ok, res} = Connect.connect_block(acc, b, entry, @p, idx)
        Exnode.Archive.connect(acc, b, entry.height, res.spent)
      end)

    {:ok, _} = Headers.process_headers(hs, [spend_block.header])
    idx = Headers.index(hs)
    entry = Exnode.Chain.HeaderIndex.lookup(idx, spend_block.header.hash)

    assert {:error, {:consensus, "block-script-verify-flag-failed"}} =
             Connect.connect_block(a, spend_block, entry, @p, idx, script_engine: RejectAllEngine)

    assert {:ok, _} =
             Connect.connect_block(a, spend_block, entry, @p, idx, script_engine: nil)

    assert {:ok, _} =
             Connect.connect_block(a, spend_block, entry, @p, idx, script_engine: RecordingEngine)

    assert length(drain_calls()) == 1
  end
end
