# Crash and fault injection into the production snapshot code against real RocksDB.
#
#     mix run --no-start formal/audit/snapshot_faults.exs
#
# Exits 0 if every check passes, 1 otherwise. All stores live in one temporary
# directory, removed at the end.
#
# "Crash at boundary n" stops the code under test just before its n-th directory
# fsync or segment truncation. The number of boundaries is counted by an
# uninterrupted run, so a newly added fsync is covered without editing this file.
#
#   H6a  F2  one crash during a snapshot rotation
#   H6b  F2  a crash between the renames, a restore, a second crash
#   H1   F3  restore --force on a clean store, crashed
#   H1b  F3  the same on a real archive, then a node-like boot
#   H3   F4  primary with a corrupt CURRENT falls back to secondary
#   H3b  F4  primary with a corrupt MANIFEST falls back to secondary
#   H3c  F4  any other damage to primary (missing, cut or corrupt file, bad
#            metadata, bad sentinel) falls back to secondary
#   R1       a fallback restore, crashed: rejected slots never outlive truncation
#   R2       a rejected primary that heals is not restored over a diverging branch
#   R3       a permission error stops the restore instead of falling back
#   L1       the lock helper dies during a restore: nothing is changed after that
#   L2       the same during a snapshot rotation
#   R4       so does every other host or unknown error, real or injected, and the
#            store is left exactly as it was

root = Path.expand("../..", __DIR__)
Logger.configure(level: :none)

# Recompile Guard and Segments (in memory only) with a crash hook at the top of
# the functions that make up the boundaries, and KV and Snapshot with a filter on
# the results of the reads that verify a slot. The hooks live in the process
# dictionary, so concurrent cases do not interact.
hook = "    if h = Process.get(:crash_hook), do: h.()\n"
Code.compiler_options(ignore_module_conflict: true)

faulty = fn target, call -> "Process.get({:fault, #{target}}, & &1).(#{call})" end

sync_dir = "  def sync_dir!(dir, guard \\\\ nil) do\n"
truncate_dir =
  "  def truncate_dir!(root, kind, {seg, offset}, min_seg \\\\ 0, check \\\\ fn -> :ok end) do\n"
open = ":rocksdb.open_readonly(String.to_charlist(path), db_opts, cf_descs)"
get = ":rocksdb.get(db, Map.fetch!(cfs, cf), key, verify_checksums: true)"

for {file, patches} <- [
      {"lib/exnode/store/guard.ex", [{sync_dir, sync_dir <> hook}]},
      {"lib/exnode/archive/segments.ex", [{truncate_dir, truncate_dir <> hook}]},
      {"lib/exnode/store/kv.ex",
       [{open, faulty.("{:open, path}", open)}, {get, faulty.("{:get, kv_path}", get)}] ++
         [
           {"def get(%__MODULE__{db: db, cfs: cfs, guard: guard}, cf, key) do",
            "def get(%__MODULE__{db: db, cfs: cfs, guard: guard, path: kv_path}, cf, key) do"}
         ]},
      {"lib/exnode/store/snapshot.ex",
       [
         {"case File.read(path) do", "case #{faulty.("{:sentinel, dir}", "File.read(path)")} do"},
         {"<- File.ls(snap_dir)", "<- #{faulty.("{:ls, snap_dir}", "File.ls(snap_dir)")}"}
       ]}
    ] do
  source =
    for {old, new} <- patches, reduce: File.read!(Path.join(root, file)) do
      source ->
        if length(String.split(source, old)) != 2,
          do: raise("#{file}: #{String.trim(old)} not found once, update #{__ENV__.file}")

        String.replace(source, old, new)
    end

  Code.compile_string(source, file)
end

Code.compiler_options(ignore_module_conflict: false)

defmodule SnapshotFaults do
  alias Exnode.{Archive, ChainParams, StorageError}
  alias Exnode.Archive.Segments
  alias Exnode.Store.{Guard, KV, Snapshot}

  @segment_bytes 9
  @kinds [:outputs, :inputs, :witness]
  # Real-archive stores: `secondary` at @old_tip, `primary` at @tip.
  @old_tip 2
  @tip 4

  # --- crash injection ---------------------------------------------------------

  def count_boundaries(fun) do
    counter = :counters.new(1, [])
    with_hook(fn -> :counters.add(counter, 1, 1) end, fun)
    :counters.get(counter, 1)
  end

  def crash_at!(n, fun) do
    counter = :counters.new(1, [])

    hook = fn ->
      :counters.add(counter, 1, 1)
      if :counters.get(counter, 1) == n, do: throw(:injected_crash)
    end

    try do
      with_hook(hook, fun)
      raise "boundary #{n} was not reached"
    catch
      :throw, :injected_crash -> :ok
    end
  end

  defp with_hook(hook, fun) do
    Process.put(:crash_hook, hook)
    fun.()
  after
    Process.delete(:crash_hook)
  end

  # --- checks ------------------------------------------------------------------

  def check!(true, _message), do: :ok
  def check!(false, message), do: throw({:check_failed, message})

  def expect!(actual, expected, what),
    do: check!(actual == expected, "#{what}: got #{show(actual)}, want #{show(expected)}")

  defp show(term), do: inspect(term, charlists: :as_lists)

  # --- small stores: real RocksDB, dummy segments, one byte per block ----------

  # `secondary` at 1, `primary` at 2, live index at 2, segments past both.
  def build_small!(dir) do
    write_segments!(dir)
    kv = open_index!(dir)
    snap!(kv, dir, 1)
    snap!(kv, dir, 2)
    KV.close(kv)
  end

  def write_segments!(dir) do
    for kind <- @kinds do
      File.mkdir_p!(Path.dirname(segment(dir, kind)))
      File.write!(segment(dir, kind), String.duplicate("x", @segment_bytes))
    end
  end

  defp segment(dir, kind), do: Path.join([dir, "archive", "#{kind}", "00000.seg"])

  def segment_sizes(dir),
    do: @kinds |> Enum.map(&File.stat!(segment(dir, &1)).size) |> Enum.uniq()

  def untruncated?(dir), do: segment_sizes(dir) == [@segment_bytes]

  def open_index!(dir, opts \\ []) do
    opts = [mode: :canonical, block_cache_bytes: 8 * 1024 * 1024] ++ opts
    {:ok, kv} = KV.open(Path.join(dir, "index"), opts)
    kv
  end

  def snap!(kv, dir, tip) do
    ends = Map.new(@kinds, &{&1, {0, tip}})
    archive = %{tip: tip, ends: ends, wpruned: -1}
    :ok = KV.write(kv, [{:put, :meta, "archive", :erlang.term_to_binary(archive)}])
    sentinel = %{tip: %{id: tip, height: tip, hash: <<tip::256>>}, ends: ends, wpruned: -1}
    {:ok, _} = Snapshot.take_canonical!(kv, dir, sentinel)
  end

  def index_tip(dir) do
    with {:ok, ro} <- KV.open_readonly(Path.join(dir, "index"), mode: :canonical) do
      try do
        with {:ok, bin} <- KV.get(ro, :meta, "archive"), do: :erlang.binary_to_term(bin).tip
      after
        KV.close(ro)
      end
    end
  end

  def expect_restored!(dir, tip) do
    expect!(Guard.inspect_lock(dir), :clean, "lock after restore")
    expect!(index_tip(dir), tip, "index tip after restore")
    expect!(segment_sizes(dir), [tip], "segment sizes after restore")
  end

  # --- snapshot slots ----------------------------------------------------------

  def slot(dir, name), do: Path.join([dir, "snapshots", name])
  def complete?(dir, name), do: File.exists?(Path.join(slot(dir, name), "SNAPSHOT_OK"))

  def expect_rotated_slot!(dir) do
    check!(
      complete?(dir, "primary") or complete?(dir, "secondary"),
      "neither primary nor secondary is complete"
    )
  end

  def latest(dir) do
    with {:ok, slot, _, payload} <- Snapshot.latest_valid(Snapshot.snapshots_dir(dir)),
         do: {slot, payload.tip.height}
  end

  # Overwrites the matching files with garbage; returns their previous contents.
  def corrupt!(dir, slot, pattern) do
    files = Path.wildcard(Path.join(slot(dir, slot), pattern))
    check!(files != [], "no #{pattern} in #{slot}")

    for file <- files do
      good = File.read!(file)
      File.write!(file, "garbage")
      {file, good}
    end
  end

  def mark_dirty!(dir), do: Guard.ensure_restore_lock!(dir)

  def restore(dir, opts \\ []) do
    case Snapshot.restore!(dir, opts) do
      {:ok, :already_clean} -> :already_clean
      {:ok, restored} -> {restored.slot, restored.tip.height}
    end
  rescue
    e in StorageError -> {:raised, e.reason}
  end

  # --- real archive ------------------------------------------------------------

  def fixture_blocks(root, n) do
    bin = File.read!(Path.join(root, "test/fixtures/regtest/chain150.bin"))

    for(<<len::32, raw::binary-size(len) <- bin>>, do: raw)
    |> Enum.take(n)
    |> Enum.map(fn raw ->
      {:ok, block} = Exnode.Codec.Block.decode_exact(raw)
      block
    end)
  end

  def build_archive!(dir, blocks) do
    store = open_archive!(dir)
    {old, new} = blocks |> Enum.take(@tip) |> Enum.split(@old_tip)

    store =
      for part <- [old, new], reduce: store do
        store ->
          store = append!(store, part)
          a = store.archive
          ends = Map.new(a.segs, fn {kind, s} -> {kind, Segments.position(s)} end)
          sentinel = %{tip: Archive.tip(a), ends: ends, wpruned: a.wpruned}
          {:ok, _} = Snapshot.take_canonical!(store.kv, dir, sentinel)
          store
      end

    close_archive!(store)
    :ok = Guard.release_clean!(store.guard)
  end

  # Opens the store as the node does: refused by the guard if it is not clean.
  def open_archive!(dir) do
    guard = Guard.acquire!(dir, require_clean_mark: false)
    kv = open_index!(dir, guard: guard)
    genesis = ChainParams.get(:regtest).genesis
    opts = [strict_clean: true, defer_prune: true]
    archive = Archive.open(kv, Path.join(dir, "archive"), nil, genesis, opts)
    %{guard: guard, kv: kv, archive: archive}
  end

  def append!(store, blocks) do
    archive =
      Enum.reduce(blocks, store.archive, &Archive.connect(&2, &1, &2.tip.height + 1, []))

    %{store | archive: Archive.flush(archive)}
  end

  def close_archive!(store) do
    Archive.close(store.archive)
    KV.close(store.kv)
  end

  # Boots and reads every block back: `{:opened, height}` or `:refused`.
  def boot(dir, blocks) do
    store = open_archive!(dir)
    height = Archive.tip(store.archive).height

    for {block, h} <- blocks |> Enum.take(height) |> Enum.with_index(1) do
      raw = Archive.read_block(store.archive, Archive.id_at(store.archive, h))
      check!(raw == block.raw, "block #{h} reads back different bytes")
    end

    close_archive!(store)
    :ok = Guard.release_clean!(store.guard)
    {:opened, height}
  rescue
    e in StorageError ->
      if match?({:dirty_store, _, _, _}, e.reason), do: :refused, else: reraise(e, __STACKTRACE__)
  end

  # --- cases: each gets its own copy of a prepared store -----------------------

  def h6a(dir, n) do
    kv = open_index!(dir)
    crash_at!(n, fn -> snap!(kv, dir, 3) end)
    KV.close(kv)
    expect_rotated_slot!(dir)
    mark_dirty!(dir)
    {_slot, tip} = result = restore(dir)
    check!(tip in [2, 3], "restore after the crash: #{inspect(result)}")
    expect_restored!(dir, tip)
  end

  # Leaves the store as a crash between the two renames does, then restores it.
  def crash_between_renames!(dir) do
    primary = slot(dir, "primary")
    kv = open_index!(dir)

    hook = fn ->
      if not File.exists?(primary) and complete?(dir, "secondary"), do: throw(:injected_crash)
    end

    try do
      with_hook(hook, fn -> snap!(kv, dir, 3) end)
      throw({:check_failed, "the rotation never left primary missing"})
    catch
      :throw, :injected_crash -> :ok
    end

    KV.close(kv)
    mark_dirty!(dir)
    expect!(restore(dir), {:secondary, 2}, "restore between the renames")
    expect_restored!(dir, 2)
    write_segments!(dir)
  end

  def h6b(dir, n) do
    crash_between_renames!(dir)
    kv = open_index!(dir)
    crash_at!(n, fn -> snap!(kv, dir, 4) end)
    KV.close(kv)
    expect_rotated_slot!(dir)
    mark_dirty!(dir)
    {_slot, tip} = result = restore(dir)
    check!(tip in [2, 4], "restore after the second crash: #{inspect(result)}")
    expect_restored!(dir, tip)
  end

  def h1(dir, n) do
    crash_at!(n, fn -> Snapshot.restore!(dir, force: true) end)
    # Only a finished restore may look clean.
    if Guard.inspect_lock(dir) == :clean, do: expect_restored!(dir, 2)
    result = restore(dir)
    check!(result in [{:primary, 2}, :already_clean], "plain restore: #{inspect(result)}")
    expect_restored!(dir, 2)
  end

  def h1b(dir, blocks, n) do
    crash_at!(n, fn -> Snapshot.restore!(dir, force: true) end)

    case boot(dir, blocks) do
      :refused ->
        expect!(restore(dir), {:primary, @tip}, "plain restore")
        expect!(boot(dir, blocks), {:opened, @tip}, "boot after the restore")

      opened ->
        expect!(opened, {:opened, @tip}, "boot after the crash")
    end
  end

  def h3(dir, pattern) do
    mark_dirty!(dir)
    corrupt!(dir, "primary", pattern)
    expect!(restore(dir), {:secondary, 1}, "restore")
    expect_restored!(dir, 1)
    expect!(File.exists?(slot(dir, "primary")), false, "rejected primary still on disk")
    expect!(latest(dir), {:secondary, 1}, "latest_valid/1")
  end

  # Damage to one file of a slot, on a new inode: SSTs are hard links shared with
  # the other slot and index/.
  def damage!(dir, slot, pattern, damage) do
    files = Path.wildcard(Path.join(slot(dir, slot), pattern))
    check!(files != [], "no #{pattern} in #{slot}")

    for file <- files do
      bytes = File.read!(file)
      File.rm!(file)

      case damage do
        :missing -> :ok
        {:cut, part} -> File.write!(file, binary_part(bytes, 0, floor(byte_size(bytes) * part)))
        :zeroed -> File.write!(file, :binary.copy(<<0>>, byte_size(bytes)))
        :garbage -> File.write!(file, "garbage")
      end
    end
  end

  # secondary's database under primary's sentinel.
  def damage!(dir, :metadata_mismatch) do
    primary = slot(dir, "primary")
    sentinel = File.read!(Path.join(primary, "SNAPSHOT_OK"))
    File.rm_rf!(primary)
    File.cp_r!(slot(dir, "secondary"), primary)
    File.write!(Path.join(primary, "SNAPSHOT_OK"), sentinel)
  end

  # Well-formed envelopes with a payload or version that is not a canonical one.
  def damage!(dir, {:sentinel, version, data}) do
    body = ["exnode-snapshot-ok", <<version>>, data]
    bytes = [body, Exnode.Crypto.Hash.hash256(IO.iodata_to_binary(body))]
    File.write!(Path.join(slot(dir, "primary"), "SNAPSHOT_OK"), bytes)
  end

  def damages do
    files =
      for pattern <- ["CURRENT", "MANIFEST-*", "*.sst", "SNAPSHOT_OK"],
          # At 0.4 the MANIFEST loses column families, at 0.9 only table files.
          damage <- [:missing, :zeroed, :garbage, {:cut, 0}, {:cut, 0.4}, {:cut, 0.9}],
          do: &damage!(&1, "primary", pattern, damage)

    derived = :erlang.term_to_binary(%{kind: :derived})

    others =
      for damage <- [
            :metadata_mismatch,
            {:sentinel, 1, "undecodable"},
            {:sentinel, 9, derived},
            {:sentinel, 1, derived},
            {:sentinel, 1, :erlang.term_to_binary(:not_a_map)}
          ],
          do: &damage!(&1, damage)

    files ++ others
  end

  def h3c(dir, damage) do
    mark_dirty!(dir)
    damage.(dir)
    expect!(restore(dir), {:secondary, 1}, "restore")
    expect_restored!(dir, 1)
    expect!(File.exists?(slot(dir, "primary")), false, "rejected primary still on disk")
  end

  # Marks a store dirty with every slot before `chosen` corrupt.
  def reject_before!(dir, :secondary) do
    mark_dirty!(dir)
    corrupt!(dir, "primary", "CURRENT")
  end

  def reject_before!(dir, :staging) do
    File.cp_r!(slot(dir, "primary"), slot(dir, "staging"))
    corrupt!(dir, "secondary", "CURRENT")
    reject_before!(dir, :secondary)
  end

  def r1(dir, chosen, n) do
    {rejected, tip} =
      case chosen do
        :secondary -> {["primary"], 1}
        :staging -> {["primary", "secondary"], 2}
      end

    healthy = for {file, good} <- reject_before!(dir, chosen), do: {file, good}
    crash_at!(n, fn -> Snapshot.restore!(dir) end)

    # A promoted staging is named primary: only the corrupt slots count.
    left =
      Enum.filter(rejected, &(File.read(Path.join(slot(dir, &1), "CURRENT")) == {:ok, "garbage"}))

    check!(left == [] or untruncated?(dir), "#{inspect(left)} outlived the truncation")

    # Heal what is left of primary: it may only win if nothing was truncated yet.
    for {file, good} <- healthy, File.exists?(file), left != [], do: File.write!(file, good)
    result = restore(dir)

    if left == [] do
      allowed =
        [{chosen, tip}, :already_clean] ++ if(chosen == :staging, do: [{:primary, tip}], else: [])

      check!(result in allowed, "retry: #{inspect(result)}")
      expect_restored!(dir, tip)
    else
      check!(match?({_slot, _tip}, result) and elem(result, 0) != :raised, inspect(result))
      expect_restored!(dir, elem(result, 1))
    end
  end

  def r2(dir, blocks) do
    mark_dirty!(dir)
    saved = corrupt!(dir, "primary", "CURRENT")
    expect!(restore(dir), {:secondary, @old_tip}, "first restore")

    # The cause of the rejection goes away (a no-op if primary was removed).
    for {file, good} <- saved, File.exists?(file), do: File.write!(file, good)

    # Later fixture blocks stand in for another branch: the archive does not
    # validate them, and only their bytes matter here.
    store = append!(open_archive!(dir), Enum.drop(blocks, @tip))
    close_archive!(store)
    Guard.abandon(store.guard)

    expect!(restore(dir), {:secondary, @old_tip}, "restore after the diverging branch")
    expect!(boot(dir, blocks), {:opened, @old_tip}, "boot")
  end

  def r3(dir) do
    mark_dirty!(dir)
    current = Path.join(slot(dir, "primary"), "CURRENT")
    File.chmod!(current, 0)

    case File.read(current) do
      {:error, :eacces} ->
        result = restore(dir)

        check!(
          match?({:raised, {:snapshot_unavailable, :primary, _}}, result),
          "restore with an unreadable primary: #{inspect(result)}"
        )

        check!(untruncated?(dir), "segments were truncated")
        check!(complete?(dir, "secondary"), "secondary was removed")
        File.chmod!(current, 0o644)
        expect!(restore(dir), {:primary, 2}, "restore once readable")
        expect_restored!(dir, 2)

      {:ok, _} ->
        {:skip, "running as root: file permissions do not apply"}
    end
  end

  # Everything under `dir` but RocksDB's info logs, which a read-only open adds,
  # and the empty file that carries the restore's OS lock.
  defp tree(dir) do
    for path <- Path.wildcard(Path.join(dir, "**"), match_dot: true),
        not String.starts_with?(Path.basename(path), "LOG"),
        path != Guard.os_lock_path(dir) do
      stat = File.lstat!(path)
      content = if stat.type == :regular, do: File.read!(path)
      {path, stat.type, stat.inode, stat.size, content}
    end
  end

  @posix [:eio, :estale, :etimedout, :enospc, :edquot, :eacces, :eperm] ++
           [:emfile, :enfile, :enomem, :eagain, :enotdir, :eunknown]

  # As observed from this RocksDB with these errnos injected into its system
  # calls. The strerror text at the end depends on the locale.
  @host_errors [
    "IO error: While pread offset 0 len 53: 000009.sst: Input/output error",
    "IO error: While pread offset 0 len 53: 000009.sst: Eingabe-/Ausgabefehler",
    "IO error: Stale file handle",
    "IO error: While open a file for random read: 000009.sst: Connection timed out",
    "IO error: No space left on device: While open a file: 000009.sst: No space left on device",
    "IO error: While open a file for random read: 000009.sst: Disk quota exceeded",
    "IO error: While open a file for random read: 000009.sst: Permission denied",
    "IO error: While open a file for random read: 000009.sst: Permiso denegado",
    "IO error: While open a file for random read: 000009.sst: Too many open files",
    "IO error: While open a file for random read: 000009.sst: Cannot allocate memory",
    "Not implemented: Compression type LZ4 is not linked with the binary.",
    "Resource busy: ",
    "Unknown code(99): "
  ]

  # What fails on a slot: a real error through a symlink, or an injected one.
  def host_errors do
    real =
      for pattern <- ["SNAPSHOT_OK", "CURRENT", "MANIFEST-*"],
          target <- [
            :loop | if(File.read("/proc/self/mem") == {:error, :eio}, do: [:eio], else: [])
          ],
          do: {:symlink, pattern, target}

    injected =
      for(op <- [:sentinel, :ls], reason <- @posix, do: {op, reason}) ++
        for message <- @host_errors,
            {op, tag} <- [open: :db_open, get: :unknown_status_error],
            do: {op, {tag, String.to_charlist(message)}}

    [{:symlink, "*.sst", :loop} | real] ++ injected
  end

  defp with_host_error(dir, slot, {:symlink, pattern, target}, fun) do
    [file | _] = Path.wildcard(Path.join(slot(dir, slot), pattern))
    aside = dir <> ".aside"
    File.rename!(file, aside)
    File.ln_s!(if(target == :eio, do: "/proc/self/mem", else: Path.basename(file)), file)
    fun.()
    File.rm!(file)
    File.rename!(aside, file)
  end

  defp with_host_error(dir, slot, {op, reason}, fun) do
    key = {:fault, {op, slot(dir, slot)}}
    Process.put(key, fn _ -> {:error, reason} end)
    fun.()
    Process.delete(key)
  end

  def r4(dir, error) do
    stops! = fn slot, opts ->
      with_host_error(dir, "#{slot}", error, fn ->
        before = tree(dir)
        result = restore(dir, opts)
        what = "#{inspect(error)} on #{slot}"

        check!(
          match?({:raised, {:snapshot_unavailable, ^slot, _}}, result),
          "#{what}: #{show(result)}"
        )

        check!(tree(dir) == before, "#{what} changed the store")
      end)
    end

    # A clean store stays clean, a dirty one dirty.
    stops!.(:primary, force: true)
    mark_dirty!(dir)
    stops!.(:primary, [])

    # A damaged primary is not removed either while secondary cannot be read.
    saved = corrupt!(dir, "primary", "CURRENT")
    stops!.(:secondary, [])
    for {file, good} <- saved, do: File.write!(file, good)

    expect!(restore(dir), {:primary, 2}, "restore once the error is gone")
    expect_restored!(dir, 2)
  end

  # --- lost store lock ---------------------------------------------------------

  # A restore that takes every step: a rejected primary, trailing segments, an
  # ephemeral staging/, a partial checkpoint, and derived stores to restore, wipe
  # and reconcile.
  def prepare_full_restore!(dir) do
    reject_before!(dir, :secondary)
    for kind <- @kinds, do: File.write!(Path.join(Path.dirname(segment(dir, kind)), "00001.seg"), "x")
    File.mkdir_p!(Path.join(dir, "staging"))
    File.mkdir_p!(slot(dir, "staging.tmp"))

    filters = derived!(dir, :filters, <<0::32, 0::256>>, snapshot: true)
    mark_dirty!(filters)
    mark_dirty!(derived!(dir, :scripthash, <<9::32, 9::256>>, []))
  end

  defp derived!(dir, cf, tip, opts) do
    store = Path.join([dir, "derived", "#{cf}"])
    index = Path.join(store, "index")
    {:ok, kv} = KV.open(index, mode: :derived, column_families: [cf])
    :ok = KV.write(kv, [{:put, cf, "k", tip}])
    if opts[:snapshot], do: :ok = Snapshot.take_derived!(kv, store)
    KV.close(kv)
    store
  end

  # Kills the helpers of the locks this process holds at boundary `n`. `fun` may
  # not change anything under `watched` after that.
  defp lose_lock_at!(n, dir, watched, fun) do
    counter = :counters.new(1, [])

    hook = fn ->
      :counters.add(counter, 1, 1)

      if :counters.get(counter, 1) == n do
        {out, 0} = System.cmd("ps", ["-A", "-ww", "-o", "pid=,args="])

        for line <- String.split(out, "\n"), String.contains?(line, Guard.os_lock_path(dir)) do
          System.cmd("kill", ["-KILL", line |> String.split() |> hd()])
        end

        await_lost()
        Process.put(:tree_when_lost, tree(watched))
      end
    end

    result =
      try do
        with_hook(hook, fun)
        :finished
      rescue
        e in StorageError -> elem(e.reason, 0)
      end

    before = Process.delete(:tree_when_lost)
    check!(before != nil, "boundary #{n} was not reached")
    check!(tree(watched) == before, "the store was changed after the lock was lost")
    result
  end

  # A lock's owner process ends once it has noticed; its holders know its pid.
  defp await_lost do
    owners = for {Exnode.Store.FileLock, owner} <- Process.get_keys(), do: owner

    if Enum.all?(owners, &Process.alive?/1) do
      Process.sleep(1)
      await_lost()
    end
  end

  def l1(dir, n) do
    prepare_full_restore!(dir)
    result = lose_lock_at!(n, dir, dir, fn -> Snapshot.restore!(dir) end)
    check!(result in [:store_lock_lost, :finished], "restore: #{inspect(result)}")

    if result == :store_lock_lost and Guard.inspect_lock(dir) == :clean,
      do: throw({:check_failed, "an unfinished restore looks clean"})
  end

  def l2(dir, n) do
    guard = Guard.acquire!(dir, holder: self())
    kv = open_index!(dir, guard: guard)
    result = lose_lock_at!(n, dir, Path.join(dir, "snapshots"), fn -> snap!(kv, dir, 3) end)
    check!(result in [:store_lock_lost, :finished], "rotation: #{inspect(result)}")
    KV.close(kv)
    Guard.abandon(guard)
    expect_rotated_slot!(dir)
  end

  # --- runner ------------------------------------------------------------------

  def attempt(fun) do
    case fun.() do
      {:skip, why} -> {:skip, why}
      _ -> :pass
    end
  catch
    :throw, {:check_failed, message} -> {:fail, message}
    kind, reason -> {:fail, Exception.format(kind, reason, __STACKTRACE__)}
  end

  def run_case({name, template, fun}, tmp) do
    dir = Path.join(tmp, "case-#{System.unique_integer([:positive])}")
    File.cp_r!(template, dir)

    result = attempt(fn -> fun.(dir) end)
    File.rm_rf!(dir)
    {name, result}
  end

  # One case per boundary of the code under test. `counted` runs it uninterrupted
  # on a scratch copy; if that already fails, the failure is the only case.
  def boundaries(tmp, name, template, counted, fun) do
    scratch = Path.join(tmp, "count-#{System.unique_integer([:positive])}")

    result =
      attempt(fn ->
        File.cp_r!(template, scratch)
        count = counted.(scratch)
        check!(count > 0, "no boundary found")
        Process.put(:boundary_count, count)
      end)

    File.rm_rf!(scratch)

    case result do
      :pass ->
        for n <- 1..Process.delete(:boundary_count), do: {name, template, &fun.(&1, n)}

      {:fail, message} ->
        failed = fn _dir -> throw({:check_failed, "uninterrupted run: #{message}"}) end
        [{name, template, failed}]
    end
  end

  def main(root, tmp) do
    small = Path.join(tmp, "small")
    build_small!(small)

    archive = Path.join(tmp, "archive")
    blocks = fixture_blocks(root, @tip + 6)
    build_archive!(archive, blocks)
    {:opened, @tip} = boot(archive, blocks)

    count_snap = fn dir, tip ->
      kv = open_index!(dir)
      count = count_boundaries(fn -> snap!(kv, dir, tip) end)
      KV.close(kv)
      count
    end

    count_second_snap = fn dir ->
      crash_between_renames!(dir)
      count_snap.(dir, 4)
    end

    count_force = fn dir ->
      count_boundaries(fn -> Snapshot.restore!(dir, force: true) end)
    end

    count_fallback = fn chosen ->
      fn dir ->
        reject_before!(dir, chosen)
        count_boundaries(fn -> Snapshot.restore!(dir) end)
      end
    end

    cases =
      List.flatten([
        boundaries(tmp, "H6a F2 crash during rotation", small, &count_snap.(&1, 3), &h6a/2),
        boundaries(
          tmp,
          "H6b F2 second crash after a restore",
          small,
          count_second_snap,
          &h6b/2
        ),
        boundaries(tmp, "H1  F3 restore --force crash", small, count_force, &h1/2),
        boundaries(
          tmp,
          "H1b F3 restore --force crash, archive boot",
          archive,
          count_force,
          &h1b(&1, blocks, &2)
        ),
        {"H3  F4 corrupt CURRENT", small, &h3(&1, "CURRENT")},
        {"H3b F4 corrupt MANIFEST", small, &h3(&1, "MANIFEST-*")},
        for(d <- damages(), do: {"H3c F4 other damage to primary", small, &h3c(&1, d)}),
        for chosen <- [:secondary, :staging] do
          boundaries(
            tmp,
            "R1  crash falling back to #{chosen}",
            small,
            count_fallback.(chosen),
            &r1(&1, chosen, &2)
          )
        end,
        boundaries(
          tmp,
          "L1  lock lost during a restore",
          small,
          fn dir ->
            prepare_full_restore!(dir)
            count_boundaries(fn -> Snapshot.restore!(dir) end)
          end,
          &l1/2
        ),
        boundaries(tmp, "L2  lock lost during a rotation", small, &count_snap.(&1, 3), &l2/2),
        {"R2  diverging branch after a fallback", archive, &r2(&1, blocks)},
        {"R3  permission error on primary", small, &r3/1},
        for(e <- host_errors(), do: {"R4  host or unknown error on a slot", small, &r4(&1, e)})
      ])

    cases
    |> Task.async_stream(&run_case(&1, tmp), timeout: 120_000)
    |> Enum.map(fn {:ok, result} -> result end)
    |> Enum.chunk_by(&elem(&1, 0))
    |> Enum.map(&report/1)
    |> Enum.all?()
  end

  defp report([{name, _} | _] = results) do
    failures = for {{_, {:fail, message}}, n} <- Enum.with_index(results, 1), do: {n, message}
    skipped = for {_, {:skip, why}} <- results, do: why
    total = length(results)

    cond do
      failures != [] ->
        IO.puts("FAIL  #{name} (#{length(failures)} of #{total} cases)")
        for {n, message} <- failures, do: IO.puts("        case #{n}: #{message}")

      skipped != [] ->
        IO.puts("SKIP  #{name}: #{hd(skipped)}")

      true ->
        IO.puts("PASS  #{name} (#{total} #{if total == 1, do: "case", else: "cases"})")
    end

    failures == []
  end
end

tmp = Path.join(System.tmp_dir!(), "exnode-snapshot-faults-#{System.pid()}")
File.mkdir!(tmp)

ok? =
  try do
    SnapshotFaults.main(root, tmp)
  after
    File.rm_rf!(tmp)
  end

IO.puts(if ok?, do: "snapshot faults: PASS", else: "snapshot faults: FAIL")
if not ok?, do: System.halt(1)
