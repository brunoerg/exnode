defmodule Exnode.FormalTablesTest do
  @moduledoc """
  Exhaustively checks the production decision tables exported to Lean 4
  (`formal/lean/ExnodeFormal/Generated.lean`) and verifies zero drift between
  production Elixir code and the generated Lean artifact.
  """
  use ExUnit.Case, async: true

  alias Exnode.Chain.Outcome
  alias Exnode.ChainParams
  alias Exnode.Mempool.Accept
  alias Exnode.P2P.BlockDownload
  alias Exnode.Store.{Guard, Snapshot}

  test "Generated.lean matches live compiled production tables (zero drift)" do
    expected = Mix.Tasks.Exnode.ExportFormalTables.render()
    actual = File.read!(Path.expand("../../formal/lean/ExnodeFormal/Generated.lean", __DIR__))
    assert actual == expected
  end

  test "Store.Guard pure transition and release_decision invariants" do
    states = [:open, :clean_closed, :faulted]
    events = [:mark_clean, :clear_clean, :latch_fault]

    for e <- events do
      assert Guard.transition(:faulted, e) == :faulted
    end

    for s <- states do
      assert Guard.transition(s, :latch_fault) == :faulted
      assert Guard.release_decision(s) == :release == (s == :clean_closed)
    end

    assert Guard.release_decision(:faulted) == {:keep, :faulted}
  end

  test "Store.Snapshot.restore_decision/5 exhaustive invariants" do
    locks = [:clean, :dirty, :faulted, :corrupt_lock]
    bools = [false, true]

    for l <- locks, df <- bools, dd <- bools, fc <- bools do
      if l == :faulted or df do
        assert Snapshot.restore_decision(l, df, dd, false, fc) == :refuse_faulted
      end
    end

    for ff <- bools do
      assert Snapshot.restore_decision(:clean, false, false, ff, false) == :already_clean
      assert Snapshot.restore_decision(:clean, false, true, ff, false) == :restore_derived_only
    end
  end

  test "Chain.Outcome exhaustive consensus, CVE-2012-2459, shadow, and peer invariants" do
    stages = [:check_block, :contextual, :connect]

    kinds = [
      :consensus,
      :mutated,
      :crash,
      :local,
      :quarantined,
      :invalid_header,
      :invalid_prev,
      :missing_prev,
      :cached_invalid
    ]

    for k <- kinds do
      refute Outcome.header_invalidation?(:check_block, k)
      refute Outcome.shadow_reportable_rejection?(k, true)
    end

    for s <- stages, k <- kinds, Outcome.quarantine?(k) do
      refute Outcome.header_invalidation?(s, k)

      for ib <- [false, true], vc <- [false, true] do
        assert Outcome.peer_action(k, ib, vc) == :ignore
      end
    end

    for dup <- [false, true], k <- [:mutated, :crash, :local, :quarantined, :cached_invalid] do
      refute Outcome.shadow_reportable_rejection?(k, dup)
    end

    for ib <- [false, true], k <- [:consensus, :mutated, :cached_invalid] do
      assert Outcome.peer_action(k, ib, true) == :ignore
    end
  end

  test "Mempool.Accept.mode_policy/1 Core ATMPArgs invariants" do
    modes = [
      :single,
      :test_single,
      :reorg_readd,
      :single_in_package,
      :package_multi,
      :package_test
    ]

    for m <- modes do
      p = Accept.mode_policy(m)

      if p.package_feerates do
        assert p.package_submission
        refute p.allow_sibling_eviction
      end

      assert p.bypass_limits == (m == :reorg_readd)
      if p.test_accept, do: refute(p.bypass_limits)
    end
  end

  test "BlockDownload.stall_decision/5 never self-stalls and enforces exact conditions" do
    for picked <- [false, true],
        win <- [false, true],
        idle <- [false, true],
        wf <- [nil, :self, :other] do
      res = BlockDownload.stall_decision(picked, win, idle, wf, :self)
      refute res == {:mark, :self}
      assert res == {:mark, :other} == (not picked and win and idle and wf == :other)
    end
  end

  test "ChainParams buried softfork height monotonicity across all networks" do
    for net <- [:mainnet, :testnet, :testnet4, :signet, :regtest] do
      p = ChainParams.get(net)
      assert p.bip34_height <= p.bip66_height
      assert p.bip66_height <= p.bip65_height
      assert p.bip65_height <= p.csv_height
      if net != :regtest, do: assert(p.csv_height <= p.segwit_height)
    end
  end
end
