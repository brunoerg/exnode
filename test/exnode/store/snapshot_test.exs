defmodule Exnode.Store.SnapshotTest do
  use ExUnit.Case, async: true
  import ExUnit.CaptureLog

  alias Exnode.{Archive, ChainParams}
  alias Exnode.Codec.Block
  alias Exnode.Store.{FileLock, Guard, KV, Snapshot}
  alias Exnode.Test.BlockBuilder, as: BB

  @moduletag :tmp_dir
  @p ChainParams.get(:regtest)
  @chain Path.expand("../../fixtures/regtest/chain150.bin", __DIR__)

  defp blocks(n) do
    @chain
    |> BB.read_chain()
    |> Enum.take(n)
    |> Enum.map(&elem(Block.decode_exact(&1), 1))
  end

  defp take_snap!(a, chain_dir) do
    meta = %{
      tip: Archive.tip(a),
      ends: Map.new(a.segs, fn {k, s} -> {k, Archive.Segments.position(s)} end),
      wpruned: a.wpruned
    }

    Snapshot.take_canonical!(a.kv, chain_dir, meta)
  end

  defp open_canonical(chain_dir, opts \\ []) do
    hot = Keyword.get(opts, :hot, Path.join(chain_dir, "archive"))
    cold = Keyword.get(opts, :cold)
    g = Guard.acquire!(chain_dir, name: "canonical", require_clean_mark: false)
    {:ok, kv} = KV.open(Path.join(chain_dir, "index"), mode: :canonical, guard: g)

    a =
      Archive.open(kv, hot, cold, @p.genesis,
        strict_clean: Keyword.get(opts, :strict_clean, false),
        defer_prune: Keyword.get(opts, :defer_prune, true),
        prune_keep: opts[:prune_keep],
        max: opts[:max]
      )

    {g, kv, a}
  end

  defp close_clean(g, kv, a) do
    Archive.close(a)
    KV.close(kv)
    :ok = Guard.release_clean!(g)
  end

  defp simulate_crash(g, kv, a) do
    Exnode.Archive.Overlay.close(a.overlay)
    Enum.each(a.segs, fn {_, s} -> Exnode.Archive.Segments.close(s) end)
    Enum.each(a.readers, fn {_, r} -> Exnode.Archive.Segments.close_reader(r) end)
    KV.close(kv)
    Guard.abandon(g)
  end

  defp slot_dir(store_dir, slot), do: Path.join([store_dir, "snapshots", slot])

  defp sentinel?(store_dir, slot),
    do: File.exists?(Path.join(slot_dir(store_dir, slot), "SNAPSHOT_OK"))

  # Tip recorded in the snapshot RocksDB itself, not in its sentinel.
  defp slot_db_height(store_dir, slot) do
    {:ok, ro} = KV.open_readonly(slot_dir(store_dir, slot), mode: :canonical)

    try do
      {:ok, bin} = KV.get(ro, :meta, "archive")
      {:ok, rec} = KV.get(ro, :blocks, <<:erlang.binary_to_term(bin).tip::32>>)
      :erlang.binary_to_term(rec).height
    after
      KV.close(ro)
    end
  end

  defp connect_and_snap!(a, chain_dir, bs) do
    Enum.reduce(bs, a, fn b, a ->
      a = Archive.connect(a, b, a.tip.height + 1, []) |> Archive.flush()
      {:ok, -1} = take_snap!(a, chain_dir)
      a
    end)
  end

  # A store with one snapshot per block (so `secondary` is one block behind
  # `primary`), then crashed. Returns the archive's last state.
  defp crashed_store!(chain_dir, bs) do
    {g, kv, a} = open_canonical(chain_dir)
    a = connect_and_snap!(a, chain_dir, bs)
    simulate_crash(g, kv, a)
    a
  end

  defp clean_store!(chain_dir, bs) do
    {g, kv, a} = open_canonical(chain_dir)
    a = connect_and_snap!(a, chain_dir, bs)
    close_clean(g, kv, a)
    a
  end

  defp assert_reopens_with(chain_dir, bs) do
    {g, kv, a} = open_canonical(chain_dir, strict_clean: true)
    assert Archive.tip(a).height == length(bs)

    for {b, h} <- Enum.with_index(bs, 1) do
      assert Archive.read_block(a, Archive.id_at(a, h)) == b.raw
    end

    close_clean(g, kv, a)
  end

  defp corrupt_db!(dir) do
    for f <- [Path.join(dir, "CURRENT") | Path.wildcard(Path.join(dir, "MANIFEST-*"))],
        do: File.write!(f, "CORRUPTED_SNAPSHOT_DB")
  end

  defp restore_with_log!(chain_dir, opts \\ []) do
    {res, log} = with_log(fn -> Snapshot.restore!(chain_dir, opts) end)
    {:ok, restored} = res
    {restored, log}
  end

  # Every file under `dir` except RocksDB's info logs, which a read-only open adds.
  defp tree(dir) do
    for path <- Path.wildcard(Path.join(dir, "**"), match_dot: true),
        not String.starts_with?(Path.basename(path), "LOG"),
        into: %{} do
      stat = File.lstat!(path)
      content = if stat.type == :regular and stat.access != :none, do: File.read(path)
      {path, {stat.type, stat.inode, stat.size, stat.mode, content}}
    end
  end

  # The restore stops at `slot` and leaves the whole store as it was.
  defp assert_stops_unchanged(chain_dir, slot, opts \\ []) do
    before = tree(chain_dir)
    err = assert_raise Exnode.StorageError, fn -> Snapshot.restore!(chain_dir, opts) end
    assert {:snapshot_unavailable, ^slot, reason} = err.reason
    assert err.message =~ "Nothing was changed"
    assert tree(chain_dir) == before
    reason
  end

  # A crashed derived `filters` store with one `SNAPSHOT_OK` snapshot in `primary`.
  defp crashed_filters_store!(filters_dir) do
    gd = Guard.acquire!(filters_dir, name: "derived:filters", require_clean_mark: false)

    {:ok, dkv} =
      KV.open(Path.join(filters_dir, "index"),
        mode: :derived,
        column_families: [:filters],
        guard: gd
      )

    :ok = KV.write(dkv, [{:put, :filters, "k", "v"}], sync: true)
    :ok = Snapshot.take_derived!(dkv, filters_dir)
    KV.close(dkv)
    Guard.abandon(gd)
  end

  test "rotated snapshots restore exact prior state after live DB corruption and torn segment tails",
       %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    cold_dir = Path.join(dir, "cold")
    bs = blocks(10)
    {first5, next5} = Enum.split(bs, 5)

    {g, kv, a} = open_canonical(chain_dir, cold: cold_dir)

    a =
      Enum.reduce(first5, a, fn b, a ->
        Archive.connect(a, b, a.tip.height + 1, [],
          commit: false,
          delta: %{created: %{}, spent: []}
        )
      end)
      |> Archive.flush()

    {:ok, -1} = take_snap!(a, chain_dir)
    snap_tip = Archive.tip(a)

    # Verify hard-linking: snapshot SSTs share inodes with live index/.
    live_ssts = Path.wildcard(Path.join([chain_dir, "index", "*.sst"]))
    snap_ssts = Path.wildcard(Path.join([chain_dir, "snapshots", "primary", "*.sst"]))
    assert live_ssts != [] and snap_ssts != []

    live_inodes = MapSet.new(live_ssts, &File.stat!(&1).inode)
    snap_inodes = MapSet.new(snap_ssts, &File.stat!(&1).inode)
    assert MapSet.size(MapSet.intersection(live_inodes, snap_inodes)) > 0

    # Write more blocks AFTER snapshot (appending to hot & cold segments and mutating live DB),
    # plus create ephemeral staging/.
    {:ok, stg} = KV.open(Path.join(chain_dir, "staging"), mode: :staging)
    :ok = KV.write(stg, [{:put, :pending, <<1::256>>, "raw"}], sync: false)
    KV.close(stg)

    a =
      Enum.reduce(next5, a, fn b, a ->
        Archive.connect(a, b, a.tip.height + 1, [],
          commit: false,
          delta: %{created: %{}, spent: []}
        )
      end)

    # Append torn garbage directly to hot outputs and cold inputs/witness segments.
    for p <- [
          Path.join([chain_dir, "archive", "outputs", "00000.seg"]),
          Path.join([cold_dir, "inputs", "00000.seg"]),
          Path.join([cold_dir, "witness", "00000.seg"])
        ] do
      File.write!(p, "TORN_TAIL_BYTES", [:append])
    end

    # Crash (flush.lock left on disk) AND trash live index/ (corrupt mutable
    # MANIFEST/CURRENT/WAL and unlink live SSTs; snapshot's hard-linked SSTs survive).
    simulate_crash(g, kv, a)

    for f <-
          Path.wildcard(Path.join([chain_dir, "index", "MANIFEST-*"])) ++
            Path.wildcard(Path.join([chain_dir, "index", "*.log"])) ++
            [Path.join([chain_dir, "index", "CURRENT"])],
        File.exists?(f),
        do: File.write!(f, "CORRUPTED_LIVE_DB")

    for f <- Path.wildcard(Path.join([chain_dir, "index", "*.sst"])), do: File.rm!(f)

    # Normal open MUST refuse the dirty store.
    assert_raise Exnode.StorageError, ~r/did not close cleanly/, fn ->
      open_canonical(chain_dir, cold: cold_dir, strict_clean: true)
    end

    # Restore recovers exact snapshot tip, truncates hot+cold tails, wipes staging/.
    {:ok, restored} = Snapshot.restore!(chain_dir, cold: cold_dir)
    assert restored.slot == :primary
    assert restored.tip == snap_tip
    refute File.exists?(Path.join(chain_dir, "staging"))
    assert Guard.inspect_lock(chain_dir) == :clean

    # Reopen with strict_clean: true succeeds and every block reconstructs byte-exactly!
    {g2, kv2, a2} = open_canonical(chain_dir, cold: cold_dir, strict_clean: true)
    assert Archive.tip(a2) == snap_tip

    for {b, h} <- Enum.with_index(first5, 1) do
      assert Archive.read_block(a2, Archive.id_at(a2, h)) == b.raw
    end

    close_clean(g2, kv2, a2)
  end

  test "crash mid-rotation (primary moved to secondary, staging incomplete) falls back to secondary",
       %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    [b1, b2] = blocks(2)

    {g, kv, a} = open_canonical(chain_dir)
    a = Archive.connect(a, b1, 1, []) |> Archive.flush()
    {:ok, -1} = take_snap!(a, chain_dir)
    tip1 = Archive.tip(a)

    a = Archive.connect(a, b2, 2, []) |> Archive.flush()
    {:ok, -1} = take_snap!(a, chain_dir)
    tip2 = Archive.tip(a)
    assert tip2.height == 2

    simulate_crash(g, kv, a)

    # Simulate crash right after `mv primary secondary` and before `mv staging primary`:
    # primary is missing (or incomplete without SNAPSHOT_OK), while secondary holds tip1.
    File.rm_rf!(Path.join([chain_dir, "snapshots", "primary"]))
    File.mkdir_p!(Path.join([chain_dir, "snapshots", "staging"]))
    File.write!(Path.join([chain_dir, "snapshots", "staging", "PARTIAL"]), "x")

    {:ok, restored} = Snapshot.restore!(chain_dir)
    assert restored.slot == :secondary
    assert restored.tip == tip1
    refute File.exists?(Path.join([chain_dir, "snapshots", "staging"]))

    {g2, kv2, a2} = open_canonical(chain_dir, strict_clean: true)
    assert Archive.tip(a2) == tip1
    assert Archive.read_block(a2, Archive.id_at(a2, 1)) == b1.raw
    close_clean(g2, kv2, a2)
  end

  test "faulted store refuses restore without --force-from-snapshot, succeeds with it", %{
    tmp_dir: dir
  } do
    chain_dir = Path.join(dir, "regtest")
    [b1] = blocks(1)

    {g, kv, a} = open_canonical(chain_dir)
    a = Archive.connect(a, b1, 1, []) |> Archive.flush()
    {:ok, -1} = take_snap!(a, chain_dir)
    tip1 = Archive.tip(a)

    capture_log(fn ->
      Guard.latch_fault(g, :segments, :eio, "simulated disk error")
    end)

    simulate_crash(g, kv, a)

    assert_raise Exnode.StorageError, ~r/--force-from-snapshot/, fn ->
      Snapshot.restore!(chain_dir)
    end

    {:ok, restored} = Snapshot.restore!(chain_dir, force_from_snapshot: true)
    assert restored.tip == tip1
    assert Guard.inspect_lock(chain_dir) == :clean
  end

  test "deferred witness pruning never deletes a witness segment referenced by any retained snapshot",
       %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    bs = blocks(40)

    {g, kv, a} = open_canonical(chain_dir, defer_prune: true, prune_keep: 10, max: 200)

    # First batch: blocks 1..20, snapshot 1 (primary only)
    a =
      Enum.reduce(Enum.take(bs, 20), a, fn b, a ->
        Archive.connect(a, b, a.tip.height + 1, [],
          commit: false,
          delta: %{created: %{}, spent: []}
        )
      end)
      |> Archive.flush()

    {:ok, safe1} = take_snap!(a, chain_dir)
    a = Archive.finalize_pruned_witness(a, safe1)
    wp1 = a.wpruned
    assert wp1 >= 0

    # Second batch: blocks 21..40, snapshot 2 -> primary has wp2, secondary still has wp1.
    a =
      Enum.reduce(Enum.drop(bs, 20), a, fn b, a ->
        Archive.connect(a, b, a.tip.height + 1, [],
          commit: false,
          delta: %{created: %{}, spent: []}
        )
      end)
      |> Archive.flush()

    {:ok, safe2} = take_snap!(a, chain_dir)
    a = Archive.finalize_pruned_witness(a, safe2)
    wp2 = a.wpruned
    assert wp2 > wp1
    assert safe2 == wp1

    # Segments > wp1 (still needed by secondary!) MUST still exist on disk!
    wdir = Path.join([chain_dir, "archive", "witness"])

    for seg <- (wp1 + 1)..wp2 do
      assert File.exists?(Path.join(wdir, String.pad_leading("#{seg}", 5, "0") <> ".seg")),
             "witness segment #{seg} deleted while secondary snapshot still references it!"
    end

    # Crashing and falling back to secondary MUST succeed!
    simulate_crash(g, kv, a)
    File.rm_rf!(Path.join([chain_dir, "snapshots", "primary"]))
    {:ok, restored} = Snapshot.restore!(chain_dir)
    assert restored.slot == :secondary
    assert restored.wpruned == wp1

    {g2, kv2, a2} =
      open_canonical(chain_dir, strict_clean: true, defer_prune: true, prune_keep: 10, max: 200)

    assert Archive.tip(a2).height == 20
    close_clean(g2, kv2, a2)
  end

  test "derived store snapshot & restore (and wipe fallback when no derived snapshot exists)", %{
    tmp_dir: dir
  } do
    chain_dir = Path.join(dir, "regtest")
    filters_dir = Path.join([chain_dir, "derived", "filters"])
    File.mkdir_p!(filters_dir)

    # Case 1: Dirty derived store with no snapshot -> wiped.
    gd = Guard.acquire!(filters_dir, name: "derived:filters", require_clean_mark: false)

    {:ok, dkv} =
      KV.open(Path.join(filters_dir, "index"),
        mode: :derived,
        column_families: [:filters],
        guard: gd
      )

    :ok = KV.write(dkv, [{:put, :filters, "k", "v"}], sync: true)
    KV.close(dkv)
    Guard.abandon(gd)

    assert Snapshot.restore_derived!(chain_dir) == %{"filters" => :wiped}
    refute File.exists?(filters_dir)

    # Case 2: Derived store with quiescent snapshot -> restored to exact snapshot state.
    File.mkdir_p!(filters_dir)
    gd2 = Guard.acquire!(filters_dir, name: "derived:filters", require_clean_mark: false)

    {:ok, dkv2} =
      KV.open(Path.join(filters_dir, "index"),
        mode: :derived,
        column_families: [:filters],
        guard: gd2
      )

    :ok = KV.write(dkv2, [{:put, :filters, "k", "v1"}], sync: true)
    :ok = Snapshot.take_derived!(dkv2, filters_dir)
    :ok = KV.write(dkv2, [{:put, :filters, "k", "v2"}], sync: true)
    KV.close(dkv2)
    Guard.abandon(gd2)

    assert Snapshot.restore_derived!(chain_dir) == %{"filters" => {:restored, :primary}}
    assert Guard.inspect_lock(filters_dir) == :clean

    {:ok, dkv3} =
      KV.open(Path.join(filters_dir, "index"), mode: :derived, column_families: [:filters])

    assert KV.get(dkv3, :filters, "k") == {:ok, "v1"}
    KV.close(dkv3)
  end

  test "restore! handles clean canonical store with dirty or faulted derived store", %{
    tmp_dir: dir
  } do
    chain_dir = Path.join(dir, "regtest")
    filters_dir = Path.join([chain_dir, "derived", "filters"])
    [b1] = blocks(1)

    # Create a clean canonical store.
    {g, kv, a} = open_canonical(chain_dir)
    a = Archive.connect(a, b1, 1, []) |> Archive.flush()
    {:ok, -1} = take_snap!(a, chain_dir)
    close_clean(g, kv, a)
    assert Guard.inspect_lock(chain_dir) == :clean

    # Case 1: Clean canonical + dirty derived (with snapshot).
    File.mkdir_p!(filters_dir)
    gd = Guard.acquire!(filters_dir, name: "derived:filters", require_clean_mark: false)

    {:ok, dkv} =
      KV.open(Path.join(filters_dir, "index"),
        mode: :derived,
        column_families: [:filters],
        guard: gd
      )

    :ok = KV.write(dkv, [{:put, :filters, "k", "v1"}], sync: true)
    :ok = Snapshot.take_derived!(dkv, filters_dir)
    :ok = KV.write(dkv, [{:put, :filters, "k", "v2"}], sync: true)
    KV.close(dkv)
    Guard.abandon(gd)

    assert {:ok, %{canonical: :already_clean, derived: %{"filters" => {:restored, :primary}}}} =
             Snapshot.restore!(chain_dir)

    assert Guard.inspect_lock(filters_dir) == :clean
    assert {:ok, :already_clean} = Snapshot.restore!(chain_dir)

    # Case 2: Clean canonical + faulted derived requires --force-from-snapshot.
    gd2 = Guard.acquire!(filters_dir, name: "derived:filters", require_clean_mark: false)

    capture_log(fn ->
      Guard.latch_fault(gd2, :kv, :eio, "derived disk fault")
    end)

    Guard.abandon(gd2)

    assert_raise Exnode.StorageError, ~r/--force-from-snapshot/, fn ->
      Snapshot.restore!(chain_dir)
    end

    assert {:ok, %{canonical: :already_clean, derived: %{"filters" => {:restored, :primary}}}} =
             Snapshot.restore!(chain_dir, force_from_snapshot: true)

    assert Guard.inspect_lock(filters_dir) == :clean
  end

  test "restore_decision/5 pure decision table covers clean, dirty, faulted, and force flags" do
    assert Snapshot.restore_decision(:clean, false, false, false, false) == :already_clean
    assert Snapshot.restore_decision(:clean, false, true, false, false) == :restore_derived_only
    assert Snapshot.restore_decision(:clean, true, true, false, false) == :refuse_faulted
    assert Snapshot.restore_decision(:clean, true, true, true, false) == :restore_derived_only
    assert Snapshot.restore_decision(:clean, false, false, false, true) == :restore_canonical
    assert Snapshot.restore_decision(:dirty, false, false, false, false) == :restore_canonical
    assert Snapshot.restore_decision(:faulted, false, false, false, false) == :refuse_faulted
    assert Snapshot.restore_decision(:faulted, false, false, true, false) == :restore_canonical

    assert Snapshot.restore_decision(:corrupt_lock, false, false, false, false) ==
             :restore_canonical
  end

  test "canonical restore behind a clean derived store wipes the ahead derived store", %{
    tmp_dir: dir
  } do
    chain_dir = Path.join(dir, "regtest")
    sh_dir = Path.join([chain_dir, "derived", "scripthash"])
    [b1, b2] = blocks(2)

    # Canonical snapshot at height 1, then advance live canonical to height 2 and crash.
    {g, kv, a} = open_canonical(chain_dir)
    a = Archive.connect(a, b1, 1, []) |> Archive.flush()
    {:ok, -1} = take_snap!(a, chain_dir)
    a = Archive.connect(a, b2, 2, []) |> Archive.flush()
    simulate_crash(g, kv, a)

    # Clean derived scripthash store whose tip is at height 2 (ahead of canonical snapshot tip 1).
    File.mkdir_p!(sh_dir)
    gd = Guard.acquire!(sh_dir, name: "derived:scripthash", require_clean_mark: false)

    {:ok, dkv} =
      KV.open(Path.join(sh_dir, "index"),
        mode: :derived,
        column_families: [:scripthash],
        guard: gd
      )

    :ok =
      KV.write(
        dkv,
        [
          {:put, :scripthash, "tip", <<2::32, b2.header.hash::binary>>},
          {:put, :scripthash, <<"h", 2::32>>, b2.header.hash}
        ],
        sync: true
      )

    :ok = Snapshot.take_derived!(dkv, sh_dir, %{cf: :scripthash, tip: {2, b2.header.hash}})
    KV.close(dkv)
    :ok = Guard.release_clean!(gd)
    assert Guard.inspect_lock(sh_dir) == :clean

    # Restoring canonical to height 1 must detect and wipe the ahead derived store.
    {:ok, restored} = Snapshot.restore!(chain_dir)
    assert restored.tip.height == 1
    assert restored.derived["scripthash"] == :wiped
    refute File.exists?(sh_dir)
  end

  test "canonical restore falls back to derived :secondary when :primary is ahead of restored canonical",
       %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    sh_dir = Path.join([chain_dir, "derived", "scripthash"])
    [b1, b2] = blocks(2)

    # Canonical snapshot at height 1, then advance live canonical to height 2 and crash.
    {g, kv, a} = open_canonical(chain_dir)
    a = Archive.connect(a, b1, 1, []) |> Archive.flush()
    {:ok, -1} = take_snap!(a, chain_dir)
    a = Archive.connect(a, b2, 2, []) |> Archive.flush()
    simulate_crash(g, kv, a)

    # Derived scripthash has :secondary at height 1 (consistent) and :primary at height 2 (ahead).
    File.mkdir_p!(sh_dir)
    gd = Guard.acquire!(sh_dir, name: "derived:scripthash", require_clean_mark: false)

    {:ok, dkv} =
      KV.open(Path.join(sh_dir, "index"),
        mode: :derived,
        column_families: [:scripthash],
        guard: gd
      )

    :ok =
      KV.write(
        dkv,
        [
          {:put, :scripthash, "tip", <<1::32, b1.header.hash::binary>>},
          {:put, :scripthash, <<"h", 1::32>>, b1.header.hash}
        ],
        sync: true
      )

    :ok = Snapshot.take_derived!(dkv, sh_dir, %{cf: :scripthash, tip: {1, b1.header.hash}})

    :ok =
      KV.write(
        dkv,
        [
          {:put, :scripthash, "tip", <<2::32, b2.header.hash::binary>>},
          {:put, :scripthash, <<"h", 2::32>>, b2.header.hash}
        ],
        sync: true
      )

    :ok = Snapshot.take_derived!(dkv, sh_dir, %{cf: :scripthash, tip: {2, b2.header.hash}})
    KV.close(dkv)
    Guard.abandon(gd)

    # Restoring canonical to height 1 must pick derived :secondary instead of wiping!
    {:ok, restored} = Snapshot.restore!(chain_dir)
    assert restored.tip.height == 1
    assert restored.derived["scripthash"] == {:restored, :secondary}
    assert Guard.inspect_lock(sh_dir) == :clean

    {:ok, dkv2} =
      KV.open(Path.join(sh_dir, "index"), mode: :derived, column_families: [:scripthash])

    assert KV.get(dkv2, :scripthash, "tip") == {:ok, <<1::32, b1.header.hash::binary>>}
    KV.close(dkv2)
  end

  # --- F2: rotation with a missing primary, and staging rescue -------------------

  test "rotation keeps secondary when primary is missing", %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    [b1, b2, b3] = blocks(3)
    crashed_store!(chain_dir, [b1, b2])

    # Crash between rename(primary, secondary) and rename(staging, primary).
    File.rm_rf!(slot_dir(chain_dir, "primary"))
    {restored, _log} = restore_with_log!(chain_dir)
    assert restored.slot == :secondary
    assert restored.tip.height == 1

    # The next rotation has no primary to move: secondary must survive it.
    {g, kv, a} = open_canonical(chain_dir, strict_clean: true)
    a = Archive.connect(a, b2, 2, []) |> Archive.flush()
    a = Archive.connect(a, b3, 3, []) |> Archive.flush()
    {:ok, -1} = take_snap!(a, chain_dir)

    assert slot_db_height(chain_dir, "primary") == 3
    assert sentinel?(chain_dir, "secondary")
    assert slot_db_height(chain_dir, "secondary") == 1
    refute File.exists?(slot_dir(chain_dir, "staging"))
    close_clean(g, kv, a)
  end

  test "a second crash before the final rename still leaves secondary restorable", %{
    tmp_dir: dir
  } do
    chain_dir = Path.join(dir, "regtest")
    [b1, b2] = blocks(2)
    crashed_store!(chain_dir, [b1, b2])
    primary = slot_dir(chain_dir, "primary")

    File.rm_rf!(primary)
    {restored, _log} = restore_with_log!(chain_dir)
    assert restored.slot == :secondary

    # Stop the real rotation exactly at rename(staging, primary): `primary` is a
    # dangling symlink, so it does not exist but a directory cannot replace it.
    {g, kv, a} = open_canonical(chain_dir, strict_clean: true)
    a = Archive.connect(a, b2, 2, []) |> Archive.flush()
    File.ln_s!("nowhere", primary)

    capture_log(fn ->
      assert_raise Exnode.StorageError, ~r/failed to rename .*staging/, fn ->
        take_snap!(a, chain_dir)
      end
    end)

    simulate_crash(g, kv, a)
    File.rm!(primary)

    assert sentinel?(chain_dir, "staging")
    assert sentinel?(chain_dir, "secondary")

    # The failed rename latched a fault, unlike a power loss: force past it.
    {restored, _log} = restore_with_log!(chain_dir, force_from_snapshot: true)
    assert restored.slot == :secondary
    assert restored.tip.height == 1
    assert_reopens_with(chain_dir, [b1])
  end

  test "rotation still moves a primary without SNAPSHOT_OK into secondary", %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    [b1, b2, b3] = blocks(3)

    {g, kv, a} = open_canonical(chain_dir)
    a = connect_and_snap!(a, chain_dir, [b1, b2])

    File.rm_rf!(slot_dir(chain_dir, "primary"))
    File.mkdir_p!(slot_dir(chain_dir, "primary"))
    File.write!(Path.join(slot_dir(chain_dir, "primary"), "PARTIAL"), "x")

    a = connect_and_snap!(a, chain_dir, [b3])
    assert sentinel?(chain_dir, "primary")
    assert slot_db_height(chain_dir, "primary") == 3
    assert File.ls!(slot_dir(chain_dir, "secondary")) == ["PARTIAL"]
    refute File.exists?(slot_dir(chain_dir, "staging"))
    close_clean(g, kv, a)
  end

  for primary <- [:missing, :broken] do
    test "restore rescues a complete snapshots/staging and promotes it (primary #{primary})", %{
      tmp_dir: dir
    } do
      chain_dir = Path.join(dir, "regtest")
      bs = blocks(2)
      crashed_store!(chain_dir, bs)

      File.rm_rf!(slot_dir(chain_dir, "secondary"))
      File.rename!(slot_dir(chain_dir, "primary"), slot_dir(chain_dir, "staging"))

      if unquote(primary) == :broken do
        File.mkdir_p!(slot_dir(chain_dir, "primary"))
        File.write!(Path.join(slot_dir(chain_dir, "primary"), "PARTIAL"), "x")
      end

      {restored, log} = restore_with_log!(chain_dir)
      assert %{slot: :staging, tip: %{height: 2}} = restored
      assert log =~ "falling back to staging snapshot"
      assert log =~ "promoting it"

      assert sentinel?(chain_dir, "primary")
      refute File.exists?(Path.join(slot_dir(chain_dir, "primary"), "PARTIAL"))
      refute File.exists?(slot_dir(chain_dir, "staging"))
      assert {:ok, :primary, _, _} = Snapshot.latest_valid(Snapshot.snapshots_dir(chain_dir))
      assert_reopens_with(chain_dir, bs)
    end
  end

  test "incomplete, corrupt, non-canonical or staging.tmp checkpoints are never rescued", %{
    tmp_dir: dir
  } do
    chain_dir = Path.join(dir, "regtest")
    crashed_store!(chain_dir, blocks(1))
    staging = slot_dir(chain_dir, "staging")
    sentinel = Path.join(staging, "SNAPSHOT_OK")
    File.rename!(slot_dir(chain_dir, "primary"), staging)
    refute File.exists?(slot_dir(chain_dir, "secondary"))
    good = File.read!(sentinel)

    assert_no_valid_snapshot = fn ->
      err = assert_raise Exnode.StorageError, fn -> Snapshot.restore!(chain_dir) end
      assert err.reason == :no_valid_snapshot
      assert {:dirty, _} = Guard.inspect_lock(chain_dir)
      assert File.dir?(Path.join(chain_dir, "index"))
    end

    File.rm!(sentinel)
    assert_no_valid_snapshot.()

    File.write!(sentinel, binary_part(good, 0, byte_size(good) - 1) <> "!")
    assert_no_valid_snapshot.()

    # A valid sentinel, but of a derived checkpoint.
    other = Path.join(dir, "other")
    crashed_filters_store!(other)
    File.cp!(Path.join(slot_dir(other, "primary"), "SNAPSHOT_OK"), sentinel)
    assert_no_valid_snapshot.()

    # A complete checkpoint, but under the staging.tmp name.
    File.write!(sentinel, good)
    File.rename!(staging, slot_dir(chain_dir, "staging.tmp"))
    assert_no_valid_snapshot.()

    # Control: the same checkpoint is accepted as staging.
    File.rename!(slot_dir(chain_dir, "staging.tmp"), staging)
    {restored, _log} = restore_with_log!(chain_dir)
    assert restored.slot == :staging
  end

  test "derived stores are wiped, never rescued from snapshots/staging", %{tmp_dir: dir} do
    filters_dir = Path.join([dir, "regtest", "derived", "filters"])
    crashed_filters_store!(filters_dir)
    File.rename!(slot_dir(filters_dir, "primary"), slot_dir(filters_dir, "staging"))
    assert sentinel?(filters_dir, "staging")

    assert Snapshot.latest_valid(Snapshot.snapshots_dir(filters_dir)) ==
             {:error, :no_valid_snapshot}

    assert Snapshot.restore_derived_store!(filters_dir) == :wiped
    refute File.exists?(filters_dir)
    assert File.ls!(Path.dirname(filters_dir)) == []
  end

  # --- F3: restore --force on a clean store --------------------------------------

  test "restore --force leaves a clean store clean when a pre-check fails", %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    bs = blocks(1)
    clean_store!(chain_dir, bs)
    seg = Path.join([chain_dir, "archive", "outputs", "00000.seg"])
    seg_bytes = File.read!(seg)

    # Segment verification fails.
    File.write!(seg, binary_part(seg_bytes, 0, byte_size(seg_bytes) - 1))

    err =
      assert_raise Exnode.StorageError, fn -> Snapshot.restore!(chain_dir, force: true) end

    assert {:short_segment, :outputs, 0, _, _} = err.reason
    assert Guard.inspect_lock(chain_dir) == :clean
    File.write!(seg, seg_bytes)

    # Snapshot verification fails.
    corrupt_db!(slot_dir(chain_dir, "primary"))

    err =
      assert_raise Exnode.StorageError, fn -> Snapshot.restore!(chain_dir, force: true) end

    assert {:snapshot_open_failed, _, _} = err.reason
    assert Guard.inspect_lock(chain_dir) == :clean

    assert_reopens_with(chain_dir, bs)
  end

  test "a crash mid restore --force on a clean store leaves it dirty and restorable", %{
    tmp_dir: dir
  } do
    chain_dir = Path.join(dir, "regtest")
    bs = blocks(2)
    clean_store!(chain_dir, bs)
    index = Path.join(chain_dir, "index")

    # Stop the real restore at its first mutation of index/: `index.old` is a
    # dangling symlink, so rename(index, index.old) fails.
    File.ln_s!("nowhere", index <> ".old")

    assert_raise Exnode.StorageError, ~r/failed to rename/, fn ->
      Snapshot.restore!(chain_dir, force: true)
    end

    File.rm!(index <> ".old")
    assert {:dirty, %{restoring: true}} = Guard.inspect_lock(chain_dir)

    # Crash one step later: index/ is already moved away.
    :ok = Guard.ensure_restore_lock!(chain_dir, name: "canonical")
    File.rename!(index, index <> ".old")
    assert {:dirty, %{restoring: true}} = Guard.inspect_lock(chain_dir)

    assert_raise Exnode.StorageError, ~r/did not close cleanly/, fn ->
      Guard.acquire!(chain_dir)
    end

    refute File.exists?(index)

    # A plain restore (without force) recovers.
    {:ok, restored} = Snapshot.restore!(chain_dir)
    assert restored.slot == :primary
    assert Guard.inspect_lock(chain_dir) == :clean
    refute File.exists?(index <> ".old")
    refute File.exists?(index <> ".restore")
    assert_reopens_with(chain_dir, bs)
  end

  # --- F4: fallback from primary to secondary ------------------------------------

  for file <- ["CURRENT", "MANIFEST-*"] do
    test "unreadable primary DB (#{file}) with a valid sentinel falls back to secondary", %{
      tmp_dir: dir
    } do
      chain_dir = Path.join(dir, "regtest")
      [b1, b2] = blocks(2)
      crashed_store!(chain_dir, [b1, b2])

      files = Path.wildcard(Path.join(slot_dir(chain_dir, "primary"), unquote(file)))
      assert files != []
      for f <- files, do: File.write!(f, "CORRUPTED_SNAPSHOT_DB")
      assert {:ok, :primary, _, _} = Snapshot.latest_valid(Snapshot.snapshots_dir(chain_dir))

      {restored, log} = restore_with_log!(chain_dir)
      assert %{slot: :secondary, tip: %{height: 1}} = restored
      assert log =~ "falling back to secondary snapshot"
      assert log =~ "failed read-only verification"
      assert_reopens_with(chain_dir, [b1])
    end
  end

  # Two blocks on top of `prev` that differ from the fixture chain's.
  defp fork_on(prev, height) do
    b1 = BB.build(prev.header, [BB.coinbase(height, 1_000)])
    b2 = BB.build(b1.header, [BB.coinbase(height + 1, 2_000)])
    [b1, b2]
  end

  test "a rejected primary is removed and never restored after a diverging fork", %{
    tmp_dir: dir
  } do
    chain_dir = Path.join(dir, "regtest")
    snaps = Snapshot.snapshots_dir(chain_dir)
    [b1, b2] = blocks(2)
    crashed_store!(chain_dir, [b1, b2])
    corrupt_db!(slot_dir(chain_dir, "primary"))

    {restored, log} = restore_with_log!(chain_dir)
    assert %{slot: :secondary, tip: %{height: 1}} = restored
    assert log =~ "removing rejected primary snapshot"
    refute File.exists?(slot_dir(chain_dir, "primary"))
    assert {:ok, :secondary, _, %{tip: %{height: 1}}} = Snapshot.latest_valid(snaps)

    # Append another branch over the truncated segments, past the rejected
    # primary's offsets, and crash before the next snapshot.
    {g, kv, a} = open_canonical(chain_dir, strict_clean: true)
    [f2, f3] = fork_on(b1, 2)
    a = Archive.connect(a, f2, 2, []) |> Archive.flush()
    a = Archive.connect(a, f3, 3, []) |> Archive.flush()
    assert Archive.read_block(a, Archive.id_at(a, 2)) == f2.raw
    simulate_crash(g, kv, a)

    {:ok, restored} = Snapshot.restore!(chain_dir)
    assert %{slot: :secondary, tip: %{height: 1}} = restored
    assert_reopens_with(chain_dir, [b1])
  end

  test "the snapshot after a fallback keeps the good secondary", %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    [b1, b2] = blocks(2)
    crashed_store!(chain_dir, [b1, b2])
    corrupt_db!(slot_dir(chain_dir, "primary"))
    {%{slot: :secondary}, _log} = restore_with_log!(chain_dir)

    {g, kv, a} = open_canonical(chain_dir, strict_clean: true)
    a = connect_and_snap!(a, chain_dir, [b2])
    assert slot_db_height(chain_dir, "primary") == 2
    assert sentinel?(chain_dir, "secondary")
    assert slot_db_height(chain_dir, "secondary") == 1
    simulate_crash(g, kv, a)

    # Both slots are usable: losing the new primary still leaves secondary.
    corrupt_db!(slot_dir(chain_dir, "primary"))
    {restored, _log} = restore_with_log!(chain_dir)
    assert %{slot: :secondary, tip: %{height: 1}} = restored
    assert_reopens_with(chain_dir, [b1])
  end

  test "falling back to staging removes both rejected slots", %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    bs = blocks(3)
    crashed_store!(chain_dir, bs)
    File.cp_r!(slot_dir(chain_dir, "primary"), slot_dir(chain_dir, "staging"))
    corrupt_db!(slot_dir(chain_dir, "primary"))
    corrupt_db!(slot_dir(chain_dir, "secondary"))

    {restored, log} = restore_with_log!(chain_dir)
    assert %{slot: :staging, tip: %{height: 3}} = restored
    assert log =~ "removing rejected primary snapshot"
    assert log =~ "removing rejected secondary snapshot"
    assert File.ls!(Snapshot.snapshots_dir(chain_dir)) == ["primary"]
    assert slot_db_height(chain_dir, "primary") == 3
    assert_reopens_with(chain_dir, bs)
  end

  # Permission bits do not bind root, so these failures cannot be produced if the
  # file stays readable.
  File.mkdir_p!("tmp")
  probe = Path.join("tmp", "chmod-probe-#{System.pid()}")
  File.write!(probe, "")
  File.chmod!(probe, 0)
  still_readable? = match?({:ok, _}, File.read(probe))
  File.rm!(probe)
  if still_readable?, do: @tag(skip: "running as root: file permissions do not apply")

  test "an unreadable (not corrupt) primary stops the restore without changing anything", %{
    tmp_dir: dir
  } do
    chain_dir = Path.join(dir, "regtest")
    bs = blocks(2)
    crashed_store!(chain_dir, bs)
    primary = slot_dir(chain_dir, "primary")
    [manifest] = Path.wildcard(Path.join(primary, "MANIFEST-*"))
    [sst | _] = Path.wildcard(Path.join(primary, "*.sst"))

    # The slot itself: not searchable (0), then searchable but not listable.
    cases =
      [{primary, 0}, {primary, 0o100}] ++
        for path <-
              [Path.join(primary, "CURRENT"), manifest, sst] ++
                [Path.join(primary, "SNAPSHOT_OK")],
            do: {path, 0}

    for {path, mode} <- cases do
      good = File.stat!(path).mode
      on_exit(fn -> File.chmod(path, good) end)
      File.chmod!(path, mode)
      assert_stops_unchanged(chain_dir, :primary)
      File.chmod!(path, good)
    end

    # Once readable again, primary is used and no block is lost.
    {:ok, restored} = Snapshot.restore!(chain_dir)
    assert %{slot: :primary, tip: %{height: 2}} = restored
    assert_reopens_with(chain_dir, bs)
  end

  # Host errors that need no privilege and also bind root: a symlink loop fails to
  # open with ELOOP, and reading /proc/self/mem at offset 0 fails with EIO.
  if not match?({:error, :eio}, File.read("/proc/self/mem")),
    do: @tag(skip: "/proc/self/mem does not give EIO here")

  test "an I/O error on primary stops the restore without changing anything", %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    bs = blocks(2)
    crashed_store!(chain_dir, bs)
    primary = slot_dir(chain_dir, "primary")
    [manifest] = Path.wildcard(Path.join(primary, "MANIFEST-*"))
    [sst | _] = Path.wildcard(Path.join(primary, "*.sst"))
    sentinel = Path.join(primary, "SNAPSHOT_OK")
    current = Path.join(primary, "CURRENT")

    # RocksDB checks the size of an SST before reading it, so no EIO for those.
    cases =
      for(path <- [sentinel, current, manifest], do: {path, "/proc/self/mem"}) ++
        for path <- [sentinel, current, manifest, sst], do: {path, Path.basename(path)}

    for {path, target} <- cases do
      File.rename!(path, Path.join(dir, "aside"))
      File.ln_s!(target, path)
      reason = assert_stops_unchanged(chain_dir, :primary)

      case {path, target} do
        {^sentinel, "/proc/self/mem"} -> assert reason == :eio
        {^sentinel, _loop} -> assert reason == :eloop
        _ -> assert {:snapshot_open_failed, ^primary, {:db_open, _}} = reason.reason
      end

      File.rm!(path)
      File.rename!(Path.join(dir, "aside"), path)
    end

    {:ok, restored} = Snapshot.restore!(chain_dir)
    assert %{slot: :primary, tip: %{height: 2}} = restored
    assert_reopens_with(chain_dir, bs)
  end

  test "a host error on secondary keeps the damaged primary, and a clean store clean", %{
    tmp_dir: dir
  } do
    chain_dir = Path.join(dir, "regtest")
    clean_store!(chain_dir, blocks(2))
    corrupt_db!(slot_dir(chain_dir, "primary"))
    sentinel = Path.join(slot_dir(chain_dir, "secondary"), "SNAPSHOT_OK")
    File.rm!(sentinel)
    File.ln_s!("SNAPSHOT_OK", sentinel)

    assert assert_stops_unchanged(chain_dir, :secondary, force: true) == :eloop
    assert Guard.inspect_lock(chain_dir) == :clean
  end

  test "real damage to a file of primary falls back to secondary", %{tmp_dir: dir} do
    [b1, b2] = blocks(2)
    template = Path.join(dir, "template")
    crashed_store!(template, [b1, b2])
    half = fn bin -> binary_part(bin, 0, div(byte_size(bin), 2)) end
    zeros = fn bin -> :binary.copy(<<0>>, byte_size(bin)) end
    garbage = fn _ -> "garbage" end

    damages =
      for(file <- ["CURRENT", "MANIFEST-*", "*.sst", "SNAPSHOT_OK"], do: {file, :missing}) ++
        for file <- ["CURRENT", "MANIFEST-*", "*.sst", "SNAPSHOT_OK"],
            damage <- [half, zeros, garbage],
            do: {file, damage}

    for {{pattern, damage}, i} <- Enum.with_index(damages) do
      chain_dir = Path.join(dir, "regtest#{i}")
      # Copies share no hard links, so each slot can be damaged alone.
      File.cp_r!(template, chain_dir)
      files = Path.wildcard(Path.join(slot_dir(chain_dir, "primary"), pattern))
      assert files != []

      for f <- files do
        if damage == :missing, do: File.rm!(f), else: File.write!(f, damage.(File.read!(f)))
      end

      {restored, _log} = restore_with_log!(chain_dir)
      assert %{slot: :secondary, tip: %{height: 1}} = restored
      refute File.exists?(slot_dir(chain_dir, "primary"))
      assert_reopens_with(chain_dir, [b1])
    end
  end

  test "a MANIFEST cut at any length is damage", %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    crashed_store!(chain_dir, blocks(1))
    primary = slot_dir(chain_dir, "primary")
    [manifest] = Path.wildcard(Path.join(primary, "MANIFEST-*"))
    good = File.read!(manifest)

    errors =
      for size <- 0..(byte_size(good) - 1)//16 do
        File.write!(manifest, binary_part(good, 0, size))

        case KV.open_readonly(primary, mode: :canonical) do
          {:ok, ro} ->
            # Every column family is there, but not the table files added last.
            assert KV.get(ro, :meta, "archive") == :not_found
            KV.close(ro)
            nil

          {:error, {:db_open, msg} = reason} ->
            assert KV.damaged?(primary, reason), "cut at #{size}: #{msg}"
            to_string(msg)
        end
      end

    assert Enum.any?(errors, &(&1 && &1 =~ "Column family not found"))
  end

  test "KV.damaged?/2 accepts only positive evidence of damage", %{tmp_dir: dir} do
    File.write!(Path.join(dir, "CURRENT"), "MANIFEST-000005\n")
    File.write!(Path.join(dir, "MANIFEST-000005"), "")
    File.write!(Path.join(dir, "000010.sst"), "")
    damaged? = &KV.damaged?(dir, {:db_open, String.to_charlist(&1)})
    open = "While open a file for random read: #{dir}/000010.sst"

    assert damaged?.("Corruption: CURRENT file corrupted")
    assert damaged?.("Corruption: Corruption: IO error: No such file or directory: #{open}: x")
    assert damaged?.("Invalid argument: Column family not found: meta")

    # The errno text plays no part, in any language, nor does a missing-file text
    # about a file that is there.
    for message <- [
          "IO error: #{open}: Input/output error",
          "IO error: #{open}: Permission denied",
          "IO error: #{open}: Permiso denegado",
          "IO error: #{open}: Отказано в доступе",
          "IO error: #{open}: Connection timed out",
          "IO error: #{open}: Disk quota exceeded",
          "IO error: #{open}: Too many open files",
          "IO error: No space left on device: #{open}: No space left on device",
          "IO error: No such file or directory: #{open}: No such file or directory",
          "IO error: Stale file handle",
          "IO error: While opening: /Corruption: /CURRENT: Input/output error",
          "Not implemented: Compression type LZ4 is not linked with the binary.",
          "Invalid argument: something else",
          "Resource busy: ",
          "some future message"
        ] do
      refute damaged?.(message), message
      refute KV.damaged?(dir, {:unknown_status_error, message})
    end

    refute KV.damaged?(dir, :enoent)
    refute KV.damaged?(dir, :eio)
    refute KV.damaged?(dir, {:db_open, [0xD800]})
    refute KV.damaged?(dir, {:db_open, :unexpected})

    # A file that really is missing, whatever the message says about the errno.
    File.rm!(Path.join(dir, "000010.sst"))
    assert damaged?.("IO error: #{open}: Datei oder Verzeichnis nicht gefunden")
    refute damaged?.("IO error: While open: /elsewhere/000010.sst: x")
    refute damaged?.("Not implemented: #{open}")
    File.rm!(Path.join(dir, "MANIFEST-000005"))
    assert damaged?.("IO error: x")
    File.rm!(Path.join(dir, "CURRENT"))
    assert damaged?.("IO error: x")
    assert KV.damaged?(Path.join(dir, "gone"), :enoent)
  end

  test "primary metadata that disagrees with its sentinel falls back to secondary", %{
    tmp_dir: dir
  } do
    chain_dir = Path.join(dir, "regtest")
    [b1, b2] = blocks(2)
    crashed_store!(chain_dir, [b1, b2])

    # Tip-1 DB under the tip-2 sentinel.
    primary = slot_dir(chain_dir, "primary")
    sentinel = File.read!(Path.join(primary, "SNAPSHOT_OK"))
    File.rm_rf!(primary)
    File.cp_r!(slot_dir(chain_dir, "secondary"), primary)
    File.write!(Path.join(primary, "SNAPSHOT_OK"), sentinel)

    {restored, log} = restore_with_log!(chain_dir)
    assert %{slot: :secondary, tip: %{height: 1}} = restored
    assert log =~ "metadata does not match SNAPSHOT_OK sentinel"
    assert_reopens_with(chain_dir, [b1])
  end

  test "restore raises the primary failure when secondary is unreadable too", %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    crashed_store!(chain_dir, blocks(2))
    primary = slot_dir(chain_dir, "primary")
    corrupt_db!(primary)
    corrupt_db!(slot_dir(chain_dir, "secondary"))

    err = assert_raise Exnode.StorageError, fn -> Snapshot.restore!(chain_dir) end
    assert {:snapshot_open_failed, ^primary, _} = err.reason
    assert err.message =~ "no other usable snapshot: secondary: "
    assert err.message =~ "staging: no valid SNAPSHOT_OK (:enoent)"
    assert {:dirty, _} = Guard.inspect_lock(chain_dir)
  end

  test "a segment check failure raises instead of falling back to secondary", %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    crashed_store!(chain_dir, blocks(2))
    snaps = Snapshot.snapshots_dir(chain_dir)

    {:ok, :primary, primary, %{ends: %{outputs: {0, end2}}}} = Snapshot.latest_valid(snaps)
    # The older slot's sentinel, read as if it were alone.
    File.rename!(primary, primary <> ".aside")
    {:ok, :secondary, _, %{ends: %{outputs: {0, end1}}}} = Snapshot.latest_valid(snaps)
    File.rename!(primary <> ".aside", primary)
    assert end1 < end2

    # Long enough for secondary, too short for primary.
    seg = Path.join([chain_dir, "archive", "outputs", "00000.seg"])
    File.write!(seg, binary_part(File.read!(seg), 0, end2 - 1))

    err = assert_raise Exnode.StorageError, fn -> Snapshot.restore!(chain_dir) end
    assert err.reason == {:short_segment, :outputs, 0, end2 - 1, end2}
    assert {:dirty, _} = Guard.inspect_lock(chain_dir)
    assert File.stat!(seg).size == end2 - 1
  end

  # --- F5: store.lock ---------------------------------------------------------------

  test "restore is refused while the canonical store is open, and works after a crash", %{
    tmp_dir: dir
  } do
    chain_dir = Path.join(dir, "regtest")
    bs = blocks(2)
    {g, kv, a} = open_canonical(chain_dir)
    a = connect_and_snap!(a, chain_dir, bs)
    before = tree(chain_dir)

    for opts <- [[], [force: true], [force_from_snapshot: true]] do
      err = assert_raise Exnode.StorageError, fn -> Snapshot.restore!(chain_dir, opts) end
      assert err.reason == {:store_in_use, "canonical", Guard.os_lock_path(chain_dir)}
    end

    assert tree(chain_dir) == before
    simulate_crash(g, kv, a)

    assert {:ok, %{slot: :primary}} = Snapshot.restore!(chain_dir)
    assert_reopens_with(chain_dir, bs)
  end

  test "restore is refused while a derived store is open", %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    crashed_store!(chain_dir, blocks(2))
    filters_dir = Path.join([chain_dir, "derived", "filters"])
    scripthash_dir = Path.join([chain_dir, "derived", "scripthash"])
    crashed_filters_store!(filters_dir)
    # Listed after filters, whose lock must be given back.
    gd = Guard.acquire!(scripthash_dir, name: "derived:scripthash")
    in_use = {:store_in_use, "derived:scripthash", Guard.os_lock_path(scripthash_dir)}

    # The empty lock file appears when a store is locked for the first time.
    before = tree(chain_dir)
    err = assert_raise Exnode.StorageError, fn -> Snapshot.restore!(chain_dir) end
    assert err.reason == in_use
    err = assert_raise Exnode.StorageError, fn -> Snapshot.restore_derived!(chain_dir) end
    assert err.reason == in_use
    assert tree(chain_dir) == before
    Guard.abandon(gd)

    # Free again at once, without a retry.
    {:ok, fd} = FileLock.try_lock(Guard.os_lock_path(filters_dir))
    err = assert_raise Exnode.StorageError, fn -> Snapshot.restore!(chain_dir) end
    assert err.reason == {:store_in_use, "derived:filters", Guard.os_lock_path(filters_dir)}
    assert tree(chain_dir) == before
    FileLock.unlock(fd)

    assert {:ok, %{derived: %{"filters" => _, "scripthash" => :wiped}}} =
             Snapshot.restore!(chain_dir)

    refute File.exists?(scripthash_dir)
  end

  test "restore of a missing directory creates nothing", %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    assert {:ok, :already_clean} = Snapshot.restore!(chain_dir)

    assert_raise Exnode.StorageError, ~r/no valid snapshot/, fn ->
      Snapshot.restore!(chain_dir, force: true)
    end

    assert Snapshot.restore_derived_store!(chain_dir) == :clean
    refute File.exists?(chain_dir)
  end

  test "restore_derived_store! is refused while the store is open", %{tmp_dir: dir} do
    filters_dir = Path.join([dir, "regtest", "derived", "filters"])
    crashed_filters_store!(filters_dir)
    :ok = Guard.remove_lock_for_restore!(filters_dir)
    gd = Guard.acquire!(filters_dir, name: "derived:filters")
    before = tree(filters_dir)

    err = assert_raise Exnode.StorageError, fn -> Snapshot.restore_derived_store!(filters_dir) end
    assert err.reason == {:store_in_use, "derived:filters", Guard.os_lock_path(filters_dir)}
    assert tree(filters_dir) == before

    Guard.abandon(gd)
    assert Snapshot.restore_derived_store!(filters_dir) == {:restored, :primary}
    assert Guard.inspect_lock(filters_dir) == :clean
  end

  # --- a lock helper that dies during a restore or a rotation ------------------------
  #
  # formal/audit/snapshot_faults.exs does this at every directory fsync.

  @doc false
  # Logger handlers run in the process that logs, so this stops the restore there.
  # Any failure is sent back to `pid` because `:logger` catches and swallows
  # exceptions raised inside a handler.
  def log(%{msg: {:string, msg}, meta: %{pid: pid}}, %{config: %{pid: pid} = config}) do
    if IO.chardata_to_string(msg) =~ config.at do
      try do
        target = Path.expand(config.lock_path)

        {owner, os_pid} =
          Enum.find_value(Process.get_keys(), fn
            {FileLock, owner} ->
              case lock_helper(owner) do
                {os_pid, cmd} -> if String.contains?(cmd, target), do: {owner, os_pid}
                nil -> nil
              end

            _ ->
              nil
          end) || raise "no live lock helper found for #{target}"

        mon = Process.monitor(owner)
        {_, 0} = System.cmd("kill", ["-KILL", "#{os_pid}"])

        receive do
          {:DOWN, ^mon, :process, ^owner, _} -> :ok
        after
          15_000 ->
            Process.demonitor(mon, [:flush])
            raise "lock owner #{inspect(owner)} did not exit after killing helper #{os_pid}"
        end

        send(pid, {:tree, tree(config.dir)})
      catch
        kind, reason ->
          send(pid, {:handler_error, kind, reason, __STACKTRACE__})
      end
    end
  end

  def log(_event, _config), do: :ok

  # The helper of the lock owned by `owner`: its OS pid and command line.
  # The owner is linked to the port that runs the helper.
  defp lock_helper(owner) do
    with {:links, links} <- Process.info(owner, :links),
         port when is_port(port) <- Enum.find(links, &is_port/1),
         {:os_pid, os_pid} <- Port.info(port, :os_pid) do
      {os_pid, helper_cmdline(os_pid)}
    else
      _ -> nil
    end
  end

  defp helper_cmdline(os_pid) do
    proc = "/proc/#{os_pid}/cmdline"

    if File.exists?(proc) do
      proc |> File.read!() |> String.replace(<<0>>, " ")
    else
      {out, 0} = System.cmd("ps", ["-ww", "-p", "#{os_pid}", "-o", "args="])
      out
    end
  end

  # Runs `fun` and kills the helper of `store_dir`'s lock when `at` is logged;
  # `dir` must not change after that.
  defp assert_stops_when_lost(dir, store_dir, at, fun) do
    id = :"lose_lock_#{System.unique_integer([:positive])}"
    config = %{pid: self(), at: at, dir: dir, lock_path: Guard.os_lock_path(store_dir)}
    :ok = :logger.add_handler(id, __MODULE__, %{config: config})

    try do
      capture_log(fn ->
        err =
          try do
            assert_raise Exnode.StorageError, fun
          after
            receive do
              {:handler_error, kind, reason, stack} ->
                :erlang.raise(kind, reason, stack)
            after
              0 -> :ok
            end
          end

        assert err.reason == {:store_lock_lost, Guard.os_lock_path(store_dir)}
      end)
    after
      :logger.remove_handler(id)
    end

    assert_received {:tree, before}
    assert tree(dir) == before
  end

  test "a canonical restore stops where its lock helper dies", %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    crashed_store!(chain_dir, blocks(3))
    corrupt_db!(slot_dir(chain_dir, "primary"))

    assert_stops_when_lost(chain_dir, chain_dir, "removing rejected primary", fn ->
      Snapshot.restore!(chain_dir)
    end)

    assert File.exists?(slot_dir(chain_dir, "primary"))

    assert {:ok, %{slot: :secondary}} =
             with_log(fn -> Snapshot.restore!(chain_dir) end) |> elem(0)
  end

  test "a derived reconcile stops where a lock helper dies", %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    filters_dir = Path.join([chain_dir, "derived", "filters"])

    for lost <- [chain_dir, filters_dir] do
      File.rm_rf!(chain_dir)
      crashed_store!(chain_dir, blocks(2))
      # Clean, but its tip is in no canonical block.
      gd = Guard.acquire!(filters_dir, require_clean_mark: false)
      opts = [mode: :derived, column_families: [:filters], guard: gd]
      {:ok, dkv} = KV.open(Path.join(filters_dir, "index"), opts)
      :ok = KV.write(dkv, [{:put, :filters, "tip", <<9::32, 9::256>>}])
      KV.close(dkv)
      :ok = Guard.release_clean!(gd)

      assert_stops_when_lost(chain_dir, lost, "reconciling derived:filters", fn ->
        Snapshot.restore!(chain_dir)
      end)

      assert Guard.inspect_lock(filters_dir) == :clean
      assert {:dirty, _} = Guard.inspect_lock(chain_dir)
    end
  end

  test "a snapshot rotation changes nothing without the lock", %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    {g, kv, a} = open_canonical(chain_dir)
    a = connect_and_snap!(a, chain_dir, blocks(2))
    before = tree(Snapshot.snapshots_dir(chain_dir))

    capture_log(fn ->
      System.cmd("kill", ["-KILL", "#{g.os_lock.os_pid}"])
      Exnode.Test.Wait.wait_until(fn -> Guard.faulted?(g) end)
      assert_raise Exnode.StorageError, ~r/no longer held/, fn -> take_snap!(a, chain_dir) end
    end)

    assert tree(Snapshot.snapshots_dir(chain_dir)) == before
    simulate_crash(g, kv, a)
  end
end
