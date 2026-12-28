defmodule Exnode.Functional.CrashRecoveryTest do
  @moduledoc """
  `kill -9`: exnode, as an OS process, follows a bitcoind that keeps mining
  blocks with txs and reorganizing, and is killed at random moments. Each time
  it refuses to start on what it left until `exnode.restore` has run, and goes
  on from there. In the end it has bitcoind's chain, byte for byte, and its
  unspent outputs.
  """
  use Exnode.Lab

  alias Exnode.Test.BlockBuilder

  @moduletag timeout: 600_000
  @kills 20
  @coin 100_000_000

  # Three rounds of blocks with txs, then one with three reorgs of 4 blocks.
  defp churn(btc, coins, round) when rem(round, 4) == 3 do
    for n <- 1..3 do
      height = rpc!(btc, "getblockcount")
      rpc!(btc, "invalidateblock", [rpc!(btc, "getblockhash", [height - 3])])
      # Paying to a script of its own, no block is an invalidated one again.
      for i <- 1..6 do
        tag = Base.encode16(<<round::16, n::8, i::8>>, case: :lower)
        rpc!(btc, "generatetodescriptor", [1, "raw(04#{tag})"])
      end
    end

    coins
  end

  defp churn(btc, coins, _round) do
    {now, later} = Enum.split(coins, 3)

    for txid <- now do
      t1 = BlockBuilder.tx([{txid, 0}], [{25 * @coin, <<0x51>>}, {24 * @coin, <<0x51>>}])
      t2 = BlockBuilder.spend_op_true(t1.txid, 1, 23 * @coin)
      rpc!(btc, "generateblock", ["raw(51)", [raw_hex(t1), raw_hex(t2)]])
    end

    later
  end

  defp block(node, height) do
    {:ok, block} =
      node
      |> rpc!("getblock", [rpc!(node, "getblockhash", [height]), 0])
      |> Base.decode16!(case: :lower)
      |> Exnode.Codec.Block.decode_exact()

    block
  end

  defp caught_up?(ex, btc) do
    status = status(ex)
    tip = rpc!(btc, "getblockcount")

    status && status["committed_height"] == tip &&
      status["tip_hash"] == rpc!(btc, "getbestblockhash")
  end

  scenario "killed at random moments during sync and reorgs, it recovers",
    nodes: [btc: :core, ex: {:exnode_os, connect: [:btc], start: false}] do
    %{btc: btc, ex: ex} = net
    rpc!(btc, "generatetodescriptor", [220, "raw(51)"])
    coins = for height <- 1..100, do: hd(block(btc, height).txs).txid
    :rand.seed(:exsss, {1, 2, 3})

    {_, killed_at, _} =
      Enum.reduce(1..@kills, {coins, [], -1}, fn round, {coins, killed_at, last} ->
        coins = churn(btc, coins, round)
        # Odd rounds keep blocks batched at the tip too, for the kill to land
        # inside a batch that is not committed.
        batched = rem(round, 2) == 1
        start(ex, args: if(batched, do: ["--no-commit-at-tip"], else: []))

        # What it was restored to can be past `last` too: that is no batch yet.
        await(net, "round #{round}: progress past height #{last}", fn ->
          status = status(ex)

          status && status["tip_height"] > last &&
            (not batched or status["tip_height"] > status["committed_height"] or
               caught_up?(ex, btc))
        end)

        Process.sleep(:rand.uniform(300))
        status = status(ex)
        kill(ex)

        assert {:exited, code, output} = try_start(ex)
        assert code != 0
        assert output =~ "did not close cleanly"
        assert restore(ex) =~ "restored regtest store"

        {coins, [{status["tip_height"], status["committed_height"]} | killed_at],
         status["tip_height"]}
      end)

    assert Enum.any?(killed_at, fn {tip, committed} -> tip > committed end),
           "no kill landed inside a batch: #{inspect(killed_at)}"

    start(ex)
    await(net, "ex at bitcoind's tip", fn -> caught_up?(ex, btc) end)
    kill(ex)
    restore(ex)

    # What it recovered, with nobody to download the rest from.
    start(ex, connect: [])
    height = rpc!(btc, "getblockcount")
    assert rpc!(ex, "getbestblockhash") == rpc!(btc, "getbestblockhash")

    for height <- 0..height do
      block = block(btc, height)
      assert block(ex, height).raw == block.raw, "block #{height}"

      for tx <- block.txs, vout <- 0..(length(tx.outputs) - 1) do
        out = [Exnode.Crypto.Hash.to_hex(tx.txid), vout, false]
        assert unspent(ex, out) == unspent(btc, out), "output #{inspect(out)}"
      end
    end
  end

  defp unspent(node, out) do
    with %{} = txout <- rpc!(node, "gettxout", out),
         do:
           {txout["value"], txout["scriptPubKey"]["hex"], txout["coinbase"],
            txout["confirmations"]}
  end
end
