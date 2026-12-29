defmodule Exnode.Chain.ProvenanceTest do
  use ExUnit.Case, async: true

  alias Exnode.Chain.Provenance
  alias Exnode.Crypto.Hash
  alias Exnode.StorageError
  alias Exnode.Store.{Guard, KV}
  alias Exnode.Validation.Milestone

  test "records contiguous and disjoint ranges across multiple milestones and trims accurately" do
    m1 = %Milestone{height: 10, hash: <<1::256>>}
    m2 = %Milestone{height: 20, hash: <<2::256>>}

    prov = Provenance.empty()
    assert Provenance.fully_validated?(prov)
    assert Provenance.warning(prov) == nil

    # 1..5 under m1 (coalesces into single range)
    prov = Enum.reduce(1..5, prov, &Provenance.record(&2, &1, :milestone, m1))
    # 6..7 full
    prov = Enum.reduce(6..7, prov, &Provenance.record(&2, &1, :full, nil))
    # 8..10 under m1 (disjoint range)
    prov = Enum.reduce(8..10, prov, &Provenance.record(&2, &1, :milestone, m1))
    # 11..15 under m2 (distinct milestone)
    prov = Enum.reduce(11..15, prov, &Provenance.record(&2, &1, :milestone, m2))
    # 16..18 full
    prov = Enum.reduce(16..18, prov, &Provenance.record(&2, &1, :full, nil))

    refute Provenance.fully_validated?(prov)
    assert prov.milestone_blocks == 13
    assert prov.full_blocks == 5
    assert prov.max_assumed_height == 15
    assert length(prov.assumed_ranges) == 3

    assert Provenance.warning(prov) =~ "13 milestone-assumed historical block(s) up to height 15"
    mapped = Provenance.to_map(prov)
    assert mapped.fully_validated == false
    assert hd(mapped.assumed_ranges).milestone_hash == Hash.to_hex(m1.hash)

    # Trim above height 12 (cuts m2 range to 11..12, drops 16..18)
    t1 = Provenance.trim_above(prov, 12)
    assert t1.max_assumed_height == 12
    assert t1.milestone_blocks == 10
    assert t1.full_blocks == 2

    assert List.last(t1.assumed_ranges) == %{
             from: 11,
             to: 12,
             milestone_hash: m2.hash,
             milestone_height: 20,
             witness_omitted: false
           }

    # Trim above height 6 (drops m2 and 8..10, leaves 1..5 + height 6 full)
    t2 = Provenance.trim_above(prov, 6)
    assert t2.max_assumed_height == 5
    assert t2.milestone_blocks == 5
    assert t2.full_blocks == 1
    assert length(t2.assumed_ranges) == 1

    # Trim to height 0 (clears all assumed ranges)
    t0 = Provenance.trim_above(prov, 0)
    assert Provenance.fully_validated?(t0)
    assert t0.max_assumed_height == nil
    assert t0.milestone_blocks == 0
    assert t0.witness_omitted_blocks == 0
    assert t0.full_blocks == 0
    assert Provenance.warning(t0) == nil
  end

  test "tracks witness_omitted ranges separately, reports them in warnings, and trims accurately" do
    m1 = %Milestone{height: 15, hash: <<3::256>>}

    prov =
      Provenance.empty()
      |> then(fn p ->
        Enum.reduce(1..10, p, &Provenance.record(&2, &1, :milestone, m1, witness_omitted: true))
      end)
      |> then(fn p ->
        Enum.reduce(11..15, p, &Provenance.record(&2, &1, :milestone, m1, witness_omitted: false))
      end)
      |> then(fn p -> Enum.reduce(16..18, p, &Provenance.record(&2, &1, :full, nil)) end)

    assert prov.milestone_blocks == 15
    assert prov.witness_omitted_blocks == 10
    assert prov.full_blocks == 3
    assert length(prov.assumed_ranges) == 2
    assert Enum.at(prov.assumed_ranges, 0).witness_omitted == true
    assert Enum.at(prov.assumed_ranges, 1).witness_omitted == false
    assert Provenance.warning(prov) =~ "10 with witness downloads skipped via MSG_BLOCK"

    t = Provenance.trim_above(prov, 7)
    assert t.milestone_blocks == 7
    assert t.witness_omitted_blocks == 7
    assert t.full_blocks == 0
    assert length(t.assumed_ranges) == 1
  end

  test "persists round-trip in KV and latches StorageError on corrupt metadata" do
    dir = Path.join(System.tmp_dir!(), "exnode_prov_#{System.unique_integer([:positive])}")
    File.rm_rf!(dir)
    File.mkdir_p!(dir)
    on_exit(fn -> File.rm_rf!(dir) end)

    guard = Guard.acquire!(dir)
    on_exit(fn -> Guard.abandon(guard) end)
    {:ok, kv} = KV.open(Path.join(dir, "index"), guard: guard, mode: :legacy)

    assert Provenance.load(kv) == Provenance.empty()

    m1 = %Milestone{height: 50, hash: <<9::256>>}
    prov = Enum.reduce(1..3, Provenance.empty(), &Provenance.record(&2, &1, :milestone, m1))
    :ok = KV.write(kv, [Provenance.encode_op(prov)], sync: true)
    assert Provenance.load(kv) == prov

    # Corrupt bytes must latch the Guard and raise StorageError
    :ok = KV.write(kv, [{:put, :meta, Provenance.meta_key(), <<"corrupt-not-etf">>}], sync: true)
    assert_raise StorageError, ~r/corrupt validation_provenance/, fn -> Provenance.load(kv) end
    assert Guard.faulted?(guard)

    KV.close(kv)
  end
end
