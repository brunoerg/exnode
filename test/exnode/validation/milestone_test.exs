defmodule Exnode.Validation.MilestoneTest do
  use ExUnit.Case, async: false

  alias Exnode.ChainParams
  alias Exnode.Chain.HeaderIndex, as: Index
  alias Exnode.Crypto.Hash
  alias Exnode.Test.BlockBuilder, as: BB
  alias Exnode.Validation.{Header, Milestone, Policy}

  defp build_chain(params, count) do
    idx = Index.new()
    Index.insert(idx, Index.make_entry(params.genesis.header, nil))

    {entries, _} =
      Enum.map_reduce(1..count, params.genesis.header, fn h, prev ->
        b = BB.build(prev, [BB.coinbase(h, 50 * 100_000_000)])
        {:ok, e, _, _} = Header.accept_block_header(idx, b.header, params, true, b.header.time)
        {e, b.header}
      end)

    {idx, entries}
  end

  defp extend_from(idx, parent_header, start_h, count, params, extra_nonce_tag) do
    {entries, _} =
      Enum.map_reduce(start_h..(start_h + count - 1), parent_header, fn h, prev ->
        cb =
          BB.coinbase_with(h, 50 * 100_000_000, script_sig: <<1, h, extra_nonce_tag, 0>>)

        b = BB.build(prev, [cb], time: prev.time + 2)

        {:ok, e, _, _} =
          Header.accept_block_header(idx, b.header, params, true, b.header.time + 100)

        {e, b.header}
      end)

    entries
  end

  describe "Milestone.parse/1 and format/1" do
    test "parses map, string-keyed map, tuple, struct, and Libbitcoin hex:height string" do
      raw = :crypto.strong_rand_bytes(32)
      hex = Hash.to_hex(raw)

      assert {:ok, %Milestone{height: 900_000, hash: ^raw}} =
               Milestone.parse(%{height: 900_000, hash: hex})

      assert {:ok, %Milestone{height: 900_000, hash: ^raw}} =
               Milestone.parse(%{height: 900_000, hash: raw})

      assert {:ok, %Milestone{height: 900_000, hash: ^raw}} =
               Milestone.parse(%{"height" => 900_000, "hash" => String.upcase(hex)})

      assert {:ok, %Milestone{height: 900_000, hash: ^raw}} =
               Milestone.parse({hex, 900_000})

      assert {:ok, %Milestone{height: 900_000, hash: ^raw} = ms} =
               Milestone.parse("#{hex}:900000")

      assert {:ok, ^ms} = Milestone.parse(ms)
      assert Milestone.format(ms) == "#{hex}:900000"
    end

    test "rejects malformed milestone configurations" do
      assert {:error, _} = Milestone.parse("not-a-milestone")
      assert {:error, _} = Milestone.parse("abcd:100")
      assert {:error, _} = Milestone.parse("#{String.duplicate("zz", 32)}:100")
      assert {:error, _} = Milestone.parse("#{String.duplicate("00", 32)}:-1")
      assert {:error, _} = Milestone.parse("#{String.duplicate("00", 32)}:abc")
      assert {:error, _} = Milestone.parse(%{height: -5, hash: <<0::256>>})
      assert {:error, _} = Milestone.parse(%{height: 10, hash: <<0::128>>})
      assert {:error, _} = Milestone.parse(nil)

      assert_raise ArgumentError, fn -> Milestone.parse!("bad") end
    end
  end

  describe "Milestone.decide/3 eligibility invariants" do
    test "accepts ancestors up to and including milestone, rejects blocks above milestone" do
      p = ChainParams.get(:regtest)
      {idx, entries} = build_chain(p, 15)
      ms_entry = Enum.at(entries, 9)
      ms = %Milestone{height: ms_entry.height, hash: ms_entry.hash}

      assert ms_entry.height == 10
      assert Milestone.decide(ms, idx, Index.lookup(idx, p.genesis_hash)) == :milestone

      for e <- Enum.take(entries, 10) do
        assert Milestone.decide(ms, idx, e) == :milestone
      end

      for e <- Enum.drop(entries, 10) do
        assert {:full, "block height above milestone height"} = Milestone.decide(ms, idx, e)
      end
    end

    test "fails closed when milestone hash is absent or height mismatches" do
      p = ChainParams.get(:regtest)
      {idx, entries} = build_chain(p, 10)
      e5 = Enum.at(entries, 4)
      e8 = Enum.at(entries, 7)

      missing = %Milestone{height: 8, hash: :crypto.strong_rand_bytes(32)}
      assert {:full, "milestone header not in header index"} = Milestone.decide(missing, idx, e5)

      wrong_height = %Milestone{height: 9, hash: e8.hash}
      assert {:full, "milestone height mismatch"} = Milestone.decide(wrong_height, idx, e5)
    end

    test "height alone is insufficient: rejects side-chain block below milestone height" do
      p = ChainParams.get(:regtest)
      {idx, main} = build_chain(p, 12)
      ms_entry = Enum.at(main, 9)
      ms = %Milestone{height: ms_entry.height, hash: ms_entry.hash}

      # Create a shorter competing fork branching at height 5 (heights 6..8, all <= 10!)
      fork_base = Enum.at(main, 4)

      {:ok, fork_base_hdr} =
        Exnode.Codec.Header.decode(fork_base.raw) |> then(fn {h, ""} -> {:ok, h} end)

      fork_entries = extend_from(idx, fork_base_hdr, 6, 3, p, 0xAA)

      # Best chain is still main (height 12), milestone is on best chain...
      assert Index.best(idx).hash == List.last(main).hash
      assert Milestone.decide(ms, idx, Enum.at(main, 6)) == :milestone

      # ...yet every block on the competing fork (heights 6, 7, 8 <= milestone 10) MUST fail closed!
      for fe <- fork_entries do
        assert fe.height <= ms.height
        assert {:full, "block not an ancestor of milestone"} = Milestone.decide(ms, idx, fe)
      end
    end

    test "fails closed when competing header chain overtakes best chain" do
      p = ChainParams.get(:regtest)
      {idx, main} = build_chain(p, 10)
      ms_entry = Enum.at(main, 9)
      ms = %Milestone{height: ms_entry.height, hash: ms_entry.hash}

      assert Milestone.decide(ms, idx, Enum.at(main, 7)) == :milestone

      # Competing chain branching at height 5 grows to height 12 (more work -> becomes best!)
      fork_base = Enum.at(main, 4)
      {fork_base_hdr, ""} = Exnode.Codec.Header.decode(fork_base.raw)
      fork_entries = extend_from(idx, fork_base_hdr, 6, 7, p, 0xBB)

      assert Index.best(idx).hash == List.last(fork_entries).hash

      # Now even ancestors of the milestone fail closed because milestone is not on best chain!
      assert {:full, "milestone not on best header chain"} =
               Milestone.decide(ms, idx, Enum.at(main, 7))

      assert {:full, "milestone not on best header chain"} =
               Milestone.decide(ms, idx, Enum.at(fork_entries, 0))
    end

    test "fails closed when milestone header is marked failed" do
      p = ChainParams.get(:regtest)
      {idx, main} = build_chain(p, 10)
      ms_entry = Enum.at(main, 9)
      ms = %Milestone{height: ms_entry.height, hash: ms_entry.hash}

      assert Milestone.decide(ms, idx, Enum.at(main, 4)) == :milestone
      Index.invalidate(idx, ms_entry.hash, Index.lookup(idx, p.genesis_hash))

      assert {:full, "milestone header marked failed"} =
               Milestone.decide(ms, idx, Enum.at(main, 4))
    end
  end

  describe "Policy.new/2 and Policy.for_block/4" do
    setup do
      prev_mode = Application.get_env(:exnode, :sync_mode)
      prev_ms = Application.get_env(:exnode, :milestone)

      on_exit(fn ->
        if prev_mode == nil,
          do: Application.delete_env(:exnode, :sync_mode),
          else: Application.put_env(:exnode, :sync_mode, prev_mode)

        if prev_ms == nil,
          do: Application.delete_env(:exnode, :milestone),
          else: Application.put_env(:exnode, :milestone, prev_ms)
      end)

      :ok
    end

    test "defaults to :full with no hardcoded milestone and validates :milestone requirements" do
      p = ChainParams.get(:regtest)
      pol = Policy.new([], p)
      assert pol.sync_mode == :full
      assert pol.milestone == nil

      assert_raise ArgumentError, ~r/requires an explicit :milestone/, fn ->
        Policy.new([sync_mode: :milestone], p)
      end

      assert_raise ArgumentError, ~r/invalid sync_mode/, fn ->
        Policy.new([sync_mode: :fast], p)
      end
    end

    test "reads Application env config and lets explicit opts override it" do
      p = ChainParams.get(:regtest)
      h1 = :crypto.strong_rand_bytes(32)
      h2 = :crypto.strong_rand_bytes(32)

      Application.put_env(:exnode, :sync_mode, :milestone)
      Application.put_env(:exnode, :milestone, %{height: 50, hash: Hash.to_hex(h1)})

      pol = Policy.new([], p)
      assert pol.sync_mode == :milestone
      assert pol.milestone == %Milestone{height: 50, hash: h1}

      pol_override = Policy.new([sync_mode: :full], p)
      assert pol_override.sync_mode == :full
      assert pol_override.milestone == nil

      pol_ms_override =
        Policy.new([sync_mode: :milestone, milestone: %{height: 75, hash: h2}], p)

      assert pol_ms_override.milestone == %Milestone{height: 75, hash: h2}
    end

    test "selects :milestone up to milestone height and {:full, ...} immediately after" do
      p = ChainParams.get(:regtest)
      {idx, entries} = build_chain(p, 12)
      ms_entry = Enum.at(entries, 9)

      pol =
        Policy.new(
          [
            sync_mode: :milestone,
            milestone: %{height: 10, hash: ms_entry.hash},
            assume_valid: "0"
          ],
          p
        )

      assert Policy.for_block(pol, idx, Enum.at(entries, 0), p) == :milestone
      assert Policy.for_block(pol, idx, Enum.at(entries, 9), p) == :milestone

      assert {:full, scripts: :defer, reason: _} =
               Policy.for_block(pol, idx, Enum.at(entries, 10), p)
    end

    test "enforces strict opt-in for milestone_skip_witness and skip_witness?/3 boundary invariants" do
      p = ChainParams.get(:regtest)
      {idx, entries} = build_chain(p, 15)
      ms_entry = Enum.at(entries, 11)
      assert ms_entry.height == 12

      # Must fail fast if sync_mode != :milestone or prune_witness != true
      assert_raise ArgumentError, ~r/requires sync_mode: :milestone/, fn ->
        Policy.new([sync_mode: :full, prune_witness: true, milestone_skip_witness: true], p)
      end

      assert_raise ArgumentError, ~r/requires prune_witness: true/, fn ->
        Policy.new(
          [
            sync_mode: :milestone,
            milestone: %{height: 12, hash: ms_entry.hash},
            prune_witness: false,
            milestone_skip_witness: true
          ],
          p
        )
      end

      # Without opt-in, skip_witness? is always false even when prune_witness is true
      pol_no_optin =
        Policy.new(
          [
            sync_mode: :milestone,
            milestone: %{height: 12, hash: ms_entry.hash},
            prune_witness: true,
            prune_keep: 4
          ],
          p
        )

      refute Policy.skip_witness?(pol_no_optin, idx, Enum.at(entries, 0))

      # With opt-in and prune_keep: 4, cutoff = 12 - 4 = 8
      pol =
        Policy.new(
          [
            sync_mode: :milestone,
            milestone: %{height: 12, hash: ms_entry.hash},
            prune_witness: true,
            prune_keep: 4,
            milestone_skip_witness: true
          ],
          p
        )

      # Heights 1..8 eligible for MSG_BLOCK
      for e <- Enum.take(entries, 8) do
        assert Policy.skip_witness?(pol, idx, e)
      end

      # Heights 9..12 (last prune_keep=4 blocks before milestone) MUST keep witnesses
      for e <- Enum.slice(entries, 8, 4) do
        refute Policy.skip_witness?(pol, idx, e)
      end

      # Heights > 12 MUST keep witnesses
      for e <- Enum.drop(entries, 12) do
        refute Policy.skip_witness?(pol, idx, e)
      end

      # Side-fork block at height 6 (<= cutoff 8!) MUST NOT skip witnesses
      fork_base = Enum.at(entries, 4)
      {fork_base_hdr, ""} = Exnode.Codec.Header.decode(fork_base.raw)
      [fe6 | _] = extend_from(idx, fork_base_hdr, 6, 3, p, 0xCC)
      assert fe6.height == 6
      refute Policy.skip_witness?(pol, idx, fe6)

      # When competing chain overtakes best chain, ALL blocks fail closed
      extend_from(idx, fork_base_hdr, 6, 12, p, 0xDD)
      refute Policy.skip_witness?(pol, idx, Enum.at(entries, 2))
    end
  end
end
