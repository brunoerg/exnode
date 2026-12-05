defmodule Exnode.P2P.MilestoneAdversarialTest do
  @moduledoc """
  Adversarial P2P and block-authentication tests for milestone synchronization.

  Verifies that untrusted peers cannot exploit the milestone fast path with:
  * wrong block at an expected height
  * blocks belonging to a competing chain (even below milestone height)
  * tampered transaction data (Merkle mismatch)
  * CVE-2012-2459 duplicate-subtree Merkle malleation
  * tampered witness data / invalid witness commitment / wrong witness nonce
  * malformed serialized block bytes
  * unexpected out-of-order block delivery
  """
  use Exnode.NodeCase

  alias Exnode.{Archive, ChainParams}
  alias Exnode.Chain.{Headers, State}
  alias Exnode.Codec.Block
  alias Exnode.Test.BlockBuilder, as: BB
  alias Exnode.Test.SpendChain
  alias Exnode.Validation.Block, as: BlockRules

  describe "Block.authenticate_block/4 unit rejections" do
    test "rejects tampered tx, CVE-2012-2459 duplicate subtree, tampered witness, bad witness nonce, and unexpected pre-segwit witness" do
      p = ChainParams.get(:regtest)
      {blocks, _} = SpendChain.build(p.genesis.header, 112)
      b111 = Enum.at(blocks, 110)
      prev110 = %{height: 110}

      assert :ok = BlockRules.authenticate_block(b111, prev110, p)

      # 1. Tampered transaction (changes txid -> Merkle root mismatch)
      [cb, tx1] = b111.txs
      tampered_tx = BB.finalize(%{tx1 | locktime: 42})
      tampered_blk = %{b111 | txs: [cb, tampered_tx]}

      assert {:error, {:mutated, "bad-txnmrklroot"}} =
               BlockRules.authenticate_block(tampered_blk, prev110, p)

      # 2. CVE-2012-2459 duplicate subtree -> equal adjacent Merkle pair at level 1
      dup_blk = BB.build(Enum.at(blocks, 109).header, [cb, tx1, cb, tx1])

      assert {:error, {:mutated, "bad-txns-duplicate"}} =
               BlockRules.authenticate_block(dup_blk, prev110, p)

      # 3. Tampered witness data on SegWit tx -> witness commitment mismatch
      [in0 | rest_ins] = tx1.inputs
      bad_wit_tx = BB.finalize(%{tx1 | inputs: [%{in0 | witness: [<<0x52>>]} | rest_ins]})
      bad_wit_blk = %{b111 | txs: [cb, bad_wit_tx]}
      # Base txid is unchanged (witness doesn't change txid), so Merkle root STILL MATCHES,
      # proving witness commitment check is what catches this attack!
      assert :ok = BlockRules.check_merkle_root(bad_wit_blk)

      assert {:error, {:mutated, "bad-witness-merkle-match"}} =
               BlockRules.authenticate_block(bad_wit_blk, prev110, p)

      # 4. Bad coinbase witness nonce size
      [cb_in] = cb.inputs
      bad_nonce_cb = BB.finalize(%{cb | inputs: [%{cb_in | witness: [<<1, 2, 3>>]}]})
      bad_nonce_blk = %{b111 | txs: [bad_nonce_cb, tx1]}
      assert :ok = BlockRules.check_merkle_root(bad_nonce_blk)

      assert {:error, {:mutated, "bad-witness-nonce-size"}} =
               BlockRules.authenticate_block(bad_nonce_blk, prev110, p)

      # 5. Unexpected witness before segwit_height
      pre_segwit_p = %{p | segwit_height: 500}

      assert {:error, {:mutated, "unexpected-witness"}} =
               BlockRules.authenticate_block(b111, prev110, pre_segwit_p)
    end
  end

  describe "Adversarial P2P peer delivery during milestone sync" do
    test "rejects tampered tx, tampered witness, malformed bytes, wrong-chain block, and succeeds with honest peer",
         %{tmp_dir: dir} do
      p = ChainParams.get(:regtest)
      {blocks, _} = SpendChain.build(p.genesis.header, 113)
      ms_block = Enum.at(blocks, 112)

      %{n: n} =
        TestNode.start(dir,
          assume_valid: "0",
          sync_mode: :milestone,
          milestone: %{height: 113, hash: ms_block.header.hash}
        )

      {:ok, _} =
        Headers.process_headers(n.headers, Enum.map(blocks, & &1.header), min_pow_checked: true)

      # Sync up to block 110 cleanly.
      for b <- Enum.take(blocks, 110) do
        {:ok, _} = State.submit_block(n.chain_state, b, defer: true, requested: true)
      end

      b110 = Enum.at(blocks, 109)
      b111 = Enum.at(blocks, 110)
      b112 = Enum.at(blocks, 111)
      wait_until(fn -> State.tip(n.chain_state).hash == b110.header.hash end, 10_000)

      # Attack 1: Peer sends block 111 with tampered witness data (same header & txid merkle root!).
      [cb, tx1] = b111.txs
      [in0 | rest_ins] = tx1.inputs
      bad_wit_tx = BB.finalize(%{tx1 | inputs: [%{in0 | witness: [<<0x99>>]} | rest_ins]})
      bad_wit_raw = IO.iodata_to_binary(Block.encode(%{b111 | txs: [cb, bad_wit_tx]}))

      {pid1, sock1} = FakePeer.connect_from(n)
      FakePeer.recv(sock1, ["verack"], 1)
      ref1 = Process.monitor(pid1)
      :ok = FakePeer.send_msgs(sock1, {:block, bad_wit_raw})
      assert_receive {:DOWN, ^ref1, _, _, {:shutdown, {:misbehaving, "mutated block"}}}, 5_000
      assert State.tip(n.chain_state).hash == b110.header.hash

      # Attack 2: Peer sends block 111 with tampered transaction (Merkle mismatch).
      bad_tx_raw = IO.iodata_to_binary(Block.encode(%{b111 | txs: [cb]}))
      {pid2, sock2} = FakePeer.connect_from(n)
      FakePeer.recv(sock2, ["verack"], 1)
      ref2 = Process.monitor(pid2)
      :ok = FakePeer.send_msgs(sock2, {:block, bad_tx_raw})
      assert_receive {:DOWN, ^ref2, _, _, {:shutdown, {:misbehaving, "mutated block"}}}, 5_000
      assert State.tip(n.chain_state).hash == b110.header.hash

      # Attack 3: Peer sends malformed/truncated serialized block bytes -> dropped without crash.
      {pid3, sock3} = FakePeer.connect_from(n)
      FakePeer.recv(sock3, ["verack"], 1)
      :ok = FakePeer.send_msgs(sock3, [{:block, binary_part(b111.raw, 0, 90)}, {:ping, 7}])
      FakePeer.recv(sock3, ["pong"], 1)
      assert Process.alive?(pid3)
      assert State.tip(n.chain_state).hash == b110.header.hash

      # Attack 4: Competing-chain block at height 111 (height <= milestone 113!) with bad subsidy
      # is NOT an ancestor of milestone -> MUST NOT bypass validation!
      bad_fork_111 =
        BB.build(b110.header, [
          BB.coinbase_with(111, 0,
            script_sig: <<1, 111, 0xEE, 0>>,
            outputs: [{50 * 100_000_000 + 999, SpendChain.spk()}]
          )
        ])

      assert {:error, {:consensus, "bad-cb-amount"}} =
               State.submit_block(n.chain_state, bad_fork_111)

      # Honest peer delivers remaining blocks OUT OF ORDER (113, 112, 111) -> connects cleanly!
      {_pid4, sock4} = FakePeer.connect_from(n)
      FakePeer.recv(sock4, ["verack"], 1)

      :ok =
        FakePeer.send_msgs(sock4, [
          {:block, ms_block.raw},
          {:block, b112.raw},
          {:block, b111.raw}
        ])

      wait_until(fn -> State.tip(n.chain_state).hash == ms_block.header.hash end, 10_000)
      :ok = State.commit_now(n.chain_state)
      assert State.tip(n.chain_state).height == 113

      # Archived block 111 must reconstruct with the authentic witness!
      raw111 =
        State.with_archive(n.chain_state, &Archive.read_block(&1, Archive.id_at(&1, 111)))

      assert raw111 == b111.raw
    end
  end
end
