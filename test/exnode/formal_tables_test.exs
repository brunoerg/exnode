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
    for e <- Guard.events() do
      assert Guard.transition(:faulted, e) == :faulted
    end

    for s <- Guard.states() do
      assert Guard.transition(s, :latch_fault) == :faulted
      refute Guard.transition(s, :clear_clean) == :clean_closed
      assert Guard.release_decision(s) == :release == (s == :clean_closed)
    end

    assert Guard.transition(:open, :mark_clean) == :clean_closed
    assert Guard.release_decision(:faulted) == {:keep, :faulted}
  end

  test "Store.Snapshot.restore_decision/5 exhaustive invariants" do
    locks = Snapshot.lock_tags()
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

    for l <- [:dirty, :corrupt_lock], dd <- bools, ff <- bools, fc <- bools do
      assert Snapshot.restore_decision(l, false, dd, ff, fc) == :restore_canonical
    end

    for l <- locks, l != :faulted, dd <- bools do
      assert Snapshot.restore_decision(l, false, dd, false, true) == :restore_canonical
    end
  end

  test "Chain.Outcome exhaustive consensus, CVE-2012-2459, shadow, and peer invariants" do
    stages = Outcome.stages()
    kinds = Outcome.kinds()

    for s <- stages, k <- kinds do
      assert Outcome.header_invalidation?(s, k) ==
               (s != :check_block and
                  k in [:consensus, :invalid_header, :invalid_prev, :missing_prev])
    end

    for k <- kinds do
      assert Outcome.quarantine?(k) == k in [:crash, :local]

      for dup <- [false, true] do
        assert Outcome.shadow_reportable_rejection?(k, dup) ==
                 (not dup and k in [:consensus, :invalid_header])
      end
    end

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

    for ib <- [false, true] do
      assert Outcome.peer_action(:consensus, ib, false) == :misbehaving
      assert Outcome.peer_action(:mutated, ib, false) == :misbehaving

      for vc <- [false, true] do
        for k <- [:invalid_header, :invalid_prev, :missing_prev] do
          assert Outcome.peer_action(k, ib, vc) == :misbehaving
        end

        for k <- [:time_future, :header_low_work] do
          assert Outcome.peer_action(k, ib, vc) == :ignore
        end
      end
    end
  end

  test "Mempool.Accept.mode_policy/1 Core ATMPArgs invariants" do
    for m <- Accept.modes() do
      p = Accept.mode_policy(m)

      if p.package_feerates do
        assert p.package_submission
        refute p.allow_sibling_eviction
      end

      assert p.bypass_limits == (m == :reorg_readd)
      assert p.test_accept == m in [:test_single, :package_test]
      if p.test_accept, do: refute(p.bypass_limits)
    end

    refute Accept.mode_policy(:package_test).allow_replacement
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
    for net <- ChainParams.networks() do
      p = ChainParams.get(net)
      assert p.bip34_height <= p.bip66_height
      assert p.bip66_height <= p.bip65_height
      assert p.bip65_height <= p.csv_height
      if net != :regtest, do: assert(p.csv_height <= p.segwit_height)
    end
  end
end
