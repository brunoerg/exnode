defmodule Exnode.Store.Snapshot do
  @moduledoc """
  Quiescent, rotated store snapshots and atomic restore (libbitcoin model).

  Mutable RocksDB state (`index/` for canonical state, `derived/filters/` and
  `derived/scripthash/` for optional single-writer query indexes) is never
  trusted after an unclean shutdown or storage fault. Instead:

  1. At quiescent points (canonical commits in `Chain.State`, and between
     batches / clean shutdown in each derived index writer), `KV.checkpoint/2`
     flushes memtables to immutable SSTs (zero WAL), hard-links those SSTs, and
     fsyncs MANIFEST/CURRENT into `snapshots/staging`, writes a checksummed
     `SNAPSHOT_OK` sentinel, and rotates two slots on the same filesystem via
     atomic directory renames + directory fsyncs:
     `rm secondary -> rename(primary, secondary) -> rename(staging, primary)`.
     If `primary` is missing (a prior crash between the renames), `secondary`
     is kept and only the last rename runs.
  2. Once a first snapshot was taken, at every instant during rotation at least
     one complete snapshot (`primary`, `secondary` or `staging`) exists on disk.
  3. On restore (`restore!/2`), a dirty canonical `index/` is replaced whole
     from a hard-linked clone of the latest verified snapshot (`primary`, else
     `secondary`, else a complete `staging`, which is then promoted to
     `primary`), leaving the snapshot itself intact for idempotency. Slots
     rejected in favour of an older one are removed before anything is truncated:
     their `ends` point past the truncated segments, so they must never be
     restored later. A slot is rejected only on positive evidence of damage (see
     `damaged?/2`); after any other error, such as an I/O, permission or resource
     error, the restore stops without changing anything;
     append-only hot/cold segments are truncated to the exact `ends` recorded in
     that snapshot's `meta["archive"]`, ephemeral `staging/` is wiped, any dirty
     per-index derived store is restored from its snapshot (or wiped if no
     snapshot exists), and `flush.lock` is removed last. The OS locks of the
     canonical and all derived stores (`Guard.acquire_os_lock!/2`) are held
     throughout, so a store that is open anywhere is never touched.

  Note: because snapshots hard-link immutable SST files on the same volume and
  share the append-only segment files, restoring from a local snapshot recovers
  from clean stops (crashes/power loss) under fail-stop hardware, NOT from
  media faults or corrupted SST/segment data. Media faults require replacing
  failing hardware and resyncing from the network or restoring an independent
  off-volume backup.
  """

  require Logger

  alias Exnode.Archive.Segments
  alias Exnode.StorageError
  alias Exnode.Store.{Guard, KV}

  require Logger

  @sentinel "SNAPSHOT_OK"
  @tag "exnode-snapshot-ok"
  @version 1

  # `check_slot/3` errors that prove a slot has no usable sentinel. Every other
  # one is a `File.read/1` error, which says nothing about the snapshot itself.
  @bad_sentinel [:enoent, :truncated, :checksum, :unknown_format, :undecodable, :not_canonical]

  # Restore preference order. `staging` is a last resort for canonical stores
  # only (see `check_slot/3`): derived stores are wiped and rebuilt instead.
  @slots [{:primary, "primary"}, {:secondary, "secondary"}, {:staging, "staging"}]

  @doc "Path of the snapshots directory inside any store directory (`chain_dir` or `derived/<name>`)."
  def snapshots_dir(store_dir), do: Path.join(store_dir, "snapshots")

  @doc "Known per-index derived store directories under `chain_dir` that exist on disk."
  def derived_store_dirs(chain_dir) do
    per_index =
      for name <- ["filters", "scripthash"],
          dir = Path.join([chain_dir, "derived", name]),
          File.dir?(dir),
          do: {name, dir}

    legacy = Path.join(chain_dir, "derived")

    if per_index == [] and Guard.inspect_lock(legacy) != :clean do
      [{"derived", legacy}]
    else
      per_index
    end
  end

  @doc "Every canonical lock tag (first argument of `restore_decision/5`)."
  @spec lock_tags() :: [:clean | :dirty | :faulted | :corrupt_lock]
  def lock_tags, do: [:clean, :dirty, :faulted, :corrupt_lock]

  @doc """
  Pure restore-mode decision table given:
  * `canonical_lock` (`:clean | :dirty | :faulted | :corrupt_lock`)
  * `any_derived_faulted?` (boolean)
  * `any_derived_dirty?` (boolean)
  * `force_fault?` (`--force-from-snapshot`)
  * `force_clean?` (`--force`)

  Returns `:refuse_faulted | :already_clean | :restore_derived_only | :restore_canonical`.
  """
  @spec restore_decision(
          :clean | :dirty | :faulted | :corrupt_lock,
          boolean(),
          boolean(),
          boolean(),
          boolean()
        ) :: :refuse_faulted | :already_clean | :restore_derived_only | :restore_canonical
  def restore_decision(
        canonical_lock,
        any_derived_faulted?,
        any_derived_dirty?,
        force_fault?,
        force_clean?
      ) do
    cond do
      not force_fault? and (canonical_lock == :faulted or any_derived_faulted?) ->
        :refuse_faulted

      canonical_lock == :clean and not force_clean? and not any_derived_dirty? ->
        :already_clean

      canonical_lock == :clean and not force_clean? ->
        :restore_derived_only

      true ->
        :restore_canonical
    end
  end

  @doc """
  Takes a quiescent canonical snapshot directly from an open canonical `%KV{}`
  by reading its committed `:meta` `"archive"` and tip block record (shared by
  `Chain.State` and offline `CLI.reconsider`).
  """
  def take_canonical_from_kv!(%KV{} = kv, chain_dir) do
    case KV.get(kv, :meta, "archive") do
      {:ok, bin} ->
        meta = :erlang.binary_to_term(bin)
        {:ok, rec_bin} = KV.get(kv, :blocks, <<meta.tip::32>>)
        rec = :erlang.binary_to_term(rec_bin)

        take_canonical!(kv, chain_dir, %{
          tip: %{id: meta.tip, height: rec.height, hash: rec.hash},
          ends: meta.ends,
          wpruned: Map.get(meta, :wpruned, -1)
        })

      :not_found ->
        {:ok, -1}
    end
  end

  @doc """
  Takes a quiescent canonical snapshot of `kv` and rotates `primary` / `secondary`.

  `meta` must contain `%{tip: %{id, height, hash}, ends: %{outputs, inputs, witness}, wpruned: integer}`.

  Returns `{:ok, safe_wpruned}` where `safe_wpruned` is the minimum `wpruned`
  across all retained complete snapshots (`primary` and `secondary`, if present).
  The caller may safely delete witness segments `<= safe_wpruned` without
  breaking any retained snapshot.
  """
  def take_canonical!(%KV{} = kv, chain_dir, %{tip: _, ends: _, wpruned: _} = meta) do
    snaps = snapshots_dir(chain_dir)

    sentinel_payload = %{
      version: @version,
      kind: :canonical,
      tip: meta.tip,
      ends: meta.ends,
      wpruned: meta.wpruned,
      taken_at: System.os_time(:second)
    }

    rotate_checkpoint!(kv, snaps, sentinel_payload)
    {:ok, safe_wpruned(snaps)}
  end

  @doc """
  Takes a quiescent snapshot of a single-writer derived index DB (`store_dir/index`)
  and rotates `store_dir/snapshots/{primary,secondary}`. Must be called by that
  index's sole writer process between batches or on clean shutdown.

  Optional `meta` (e.g. `%{cf: :scripthash, tip: {height, hash}}`) is stored in
  the `SNAPSHOT_OK` sentinel so restore can verify consistency with canonical.
  """
  def take_derived!(%KV{} = kv, store_dir, meta \\ %{}) do
    snaps = snapshots_dir(store_dir)

    sentinel_payload =
      Map.merge(
        %{
          version: @version,
          kind: :derived,
          taken_at: System.os_time(:second)
        },
        Map.take(meta, [:cf, :tip])
      )

    rotate_checkpoint!(kv, snaps, sentinel_payload)
    :ok
  end

  @doc """
  Minimum `wpruned` across all valid complete snapshots currently retained in
  `snaps_dir`, or `-1` if no complete snapshot exists.
  """
  def safe_wpruned(snaps_dir) do
    vals =
      for slot <- ["primary", "secondary"],
          {:ok, payload} <- [read_sentinel(Path.join(snaps_dir, slot))],
          is_integer(payload[:wpruned]),
          do: payload.wpruned

    case vals do
      [] -> -1
      list -> Enum.min(list)
    end
  end

  @doc """
  Returns the latest snapshot in `snaps_dir` with a valid `SNAPSHOT_OK` sentinel:
  `{:ok, :primary | :secondary | :staging, dir, sentinel_payload}` or
  `{:error, :no_valid_snapshot}`. `:staging` is returned only for a canonical
  checkpoint, and only if neither `primary` nor `secondary` is valid.
  """
  def latest_valid(snaps_dir) do
    Enum.find_value(@slots, {:error, :no_valid_snapshot}, fn {slot_atom, slot_name} ->
      case check_slot(snaps_dir, slot_atom, slot_name) do
        {:ok, _, _, _} = found -> found
        {:error, _} -> nil
      end
    end)
  end

  defp check_slot(snaps_dir, slot_atom, slot_name) do
    dir = Path.join(snaps_dir, slot_name)

    case read_sentinel(dir) do
      {:ok, %{kind: :canonical} = payload} -> {:ok, slot_atom, dir, payload}
      {:ok, _payload} when slot_atom == :staging -> {:error, :not_canonical}
      {:ok, payload} -> {:ok, slot_atom, dir, payload}
      {:error, _} = err -> err
    end
  end

  @doc """
  Restores the canonical store (and any dirty derived index stores) at
  `chain_dir` from their latest complete snapshots.

  Options:
  * `:hot` — hot archive directory (default `Path.join(chain_dir, "archive")`)
  * `:cold` — cold archive directory (default same as `:hot`)
  * `:force_from_snapshot` — allow restoring even if `flush.lock` records a
    latched storage fault (default `false`)
  * `:force` — restore canonical store even if its `flush.lock` is absent (default `false`)

  Returns:
  * `{:ok, :already_clean}` if canonical and all derived stores closed cleanly
    and `force: false`
  * `{:ok, %{canonical: :already_clean, derived: derived_map}}` if canonical
    closed cleanly (`force: false`) and one or more derived stores were restored
    or wiped
  * `{:ok, %{slot, tip, ends, wpruned, taken_at, derived}}` when the canonical
    store was restored

  Raises `Exnode.StorageError` with reason `{:store_in_use, name, path}`, before
  anything was changed, if one of these stores is open.
  """
  def restore!(chain_dir, opts \\ []) do
    if File.dir?(chain_dir) do
      Guard.with_os_lock!(chain_dir, "canonical", fn canonical ->
        # Listed under the canonical lock: no node can add a derived store now.
        with_derived_locks!(derived_store_dirs(chain_dir), [canonical], fn locks ->
          restore_locked!(chain_dir, locks, opts)
        end)
      end)
    else
      restore_locked!(chain_dir, [], opts)
    end
  end

  # Runs `fun` with `locks` and the OS locks of all `stores`.
  defp with_derived_locks!([], locks, fun), do: fun.(locks)

  defp with_derived_locks!([{name, dir} | rest], locks, fun) do
    Guard.with_os_lock!(dir, derived_label(name), fn lock ->
      with_derived_locks!(rest, [lock | locks], fun)
    end)
  end

  defp derived_label(name), do: "derived:#{name}"

  defp restore_locked!(chain_dir, locks, opts) do
    hot = Keyword.get(opts, :hot, Path.join(chain_dir, "archive"))
    cold = Keyword.get(opts, :cold) || hot
    force_fault? = Keyword.get(opts, :force_from_snapshot, false)
    force_clean? = Keyword.get(opts, :force, false)

    canonical_state = Guard.inspect_lock(chain_dir)

    derived_states =
      for {name, dir} <- derived_store_dirs(chain_dir) do
        {name, dir, Guard.inspect_lock(dir)}
      end

    any_derived_faulted? =
      Enum.any?(derived_states, fn {_, _, st} -> match?({:faulted, _}, st) end)

    any_derived_dirty? = Enum.any?(derived_states, fn {_, _, st} -> st != :clean end)

    case restore_decision(
           lock_tag(canonical_state),
           any_derived_faulted?,
           any_derived_dirty?,
           force_fault?,
           force_clean?
         ) do
      :refuse_faulted ->
        check_not_faulted!(chain_dir, "canonical", canonical_state)

        for {name, dir, state} <- derived_states do
          check_not_faulted!(dir, derived_label(name), state)
        end

      :already_clean ->
        {:ok, :already_clean}

      :restore_derived_only ->
        derived = restore_derived_against_canonical!(chain_dir, locks)
        {:ok, %{canonical: :already_clean, derived: derived}}

      :restore_canonical ->
        do_restore!(chain_dir, locks, hot, cold)
    end
  end

  defp lock_tag(:clean), do: :clean
  defp lock_tag({:dirty, _}), do: :dirty
  defp lock_tag({:faulted, _}), do: :faulted
  defp lock_tag({:corrupt_lock, _}), do: :corrupt_lock

  defp check_not_faulted!(dir, label, {:faulted, info}) do
    raise StorageError,
      source: :snapshot,
      reason: {:faulted_store_requires_force, info},
      message:
        "#{label} store at #{dir} halted after a latched storage fault " <>
          "(#{inspect(info[:source])} #{inspect(info[:reason])}: #{info[:message]}). " <>
          "Local snapshots hard-link immutable SST files on the same volume and share segment files, " <>
          "so --force-from-snapshot cannot repair damaged media or corrupted SST/segment data " <>
          "(it will relink the same files). Only pass --force-from-snapshot after confirming a " <>
          "non-media fault; for media faults, replace faulty hardware and resync from the network " <>
          "or restore an independent off-volume backup"
  end

  defp check_not_faulted!(_dir, _label, _state), do: :ok

  @doc """
  Restores a dirty per-index derived store at `store_dir` (`derived/filters` or
  `derived/scripthash`) from `store_dir/snapshots/`, or wipes `store_dir` if no
  valid snapshot exists (so the index rebuilds cleanly from the canonical
  archive). Returns `:clean | {:restored, slot} | :wiped`.

  Takes the OS lock of `store_dir`, so it raises `{:store_in_use, name, path}` if
  the store is open.
  """
  def restore_derived_store!(store_dir, canonical_ctx \\ nil) do
    if File.dir?(store_dir) do
      Guard.with_os_lock!(store_dir, derived_label(Path.basename(store_dir)), fn lock ->
        restore_derived_store_locked!(store_dir, [lock], canonical_ctx)
      end)
    else
      :clean
    end
  end

  defp restore_derived_store_locked!(store_dir, locks, canonical_ctx) do
    case Guard.inspect_lock(store_dir) do
      :clean -> :clean
      _dirty -> restore_derived_from_snapshot_or_wipe!(store_dir, locks, canonical_ctx)
    end
  end

  defp restore_derived_from_snapshot_or_wipe!(store_dir, locks, canonical_ctx) do
    snaps = snapshots_dir(store_dir)
    index_dir = Path.join(store_dir, "index")
    cf = derived_cf_for_dir(store_dir)

    case latest_valid_derived(snaps, cf, canonical_ctx) do
      {:ok, slot, snap_dir, _payload} ->
        replace_db_from_snapshot!(store_dir, index_dir, snap_dir, locks)
        check_locks!(locks)
        Guard.remove_lock_for_restore!(store_dir)
        clean_staging!(snaps, locks)
        {:restored, slot}

      {:error, :no_valid_snapshot} ->
        wipe_derived_store!(store_dir, locks)
    end
  end

  defp derived_cf_for_dir(store_dir) do
    case Path.basename(store_dir) do
      "filters" -> :filters
      "scripthash" -> :scripthash
      _ -> nil
    end
  end

  defp latest_valid_derived(snaps_dir, cf, canonical_ctx) do
    slots = [{:primary, "primary"}, {:secondary, "secondary"}]

    Enum.find_value(slots, {:error, :no_valid_snapshot}, fn {slot_atom, slot_name} ->
      with {:ok, ^slot_atom, dir, payload} <- check_slot(snaps_dir, slot_atom, slot_name),
           :ok <- verify_derived_snapshot(dir, payload[:cf] || cf, payload[:tip], canonical_ctx) do
        {:ok, slot_atom, dir, payload}
      else
        _ -> nil
      end
    end)
  end

  defp verify_derived_snapshot(_dir, nil, _expected_tip, _canonical_ctx), do: :ok

  defp verify_derived_snapshot(dir, cf, expected_tip, canonical_ctx) do
    case KV.open_readonly(dir, mode: :derived, column_families: [cf]) do
      {:ok, ro} ->
        try do
          with {:ok, actual_tip} <- read_derived_tip(ro, cf),
               :ok <- verify_expected_derived_tip(actual_tip, expected_tip),
               :ok <- verify_derived_tip_against_canonical(actual_tip, canonical_ctx) do
            :ok
          end
        after
          KV.close(ro)
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp read_derived_tip(ro_derived, cf) do
    case KV.get(ro_derived, cf, "tip") do
      :not_found -> {:ok, {-1, nil}}
      {:ok, <<dh::32, dhash::binary-size(32)>>} -> {:ok, {dh, dhash}}
      {:ok, _bad} -> {:error, :corrupt_derived_tip}
    end
  end

  defp verify_expected_derived_tip(_actual, nil), do: :ok
  defp verify_expected_derived_tip(tip, tip), do: :ok

  defp verify_expected_derived_tip(actual, expected),
    do: {:error, {:tip_mismatch, actual, expected}}

  defp verify_derived_tip_against_canonical(_tip, nil), do: :ok
  defp verify_derived_tip_against_canonical({-1, nil}, _canonical_ctx), do: :ok

  defp verify_derived_tip_against_canonical({dh, dhash}, {ro_canonical, canonical_tip}) do
    if dh <= canonical_tip.height and
         block_in_canonical_at_height?(ro_canonical, dhash, dh, canonical_tip) do
      :ok
    else
      {:error, :derived_ahead_of_canonical}
    end
  end

  # Removes `flush.lock` only after `index/` and `snapshots/` are durably gone, so
  # a crash mid-wipe never leaves a clean-looking partial index. A clean store
  # being reconciled has no lock yet, so one is written first.
  #
  # The only place that unlinks a `store.lock`, whose lock the caller holds until
  # after this returns. A lock on the new file of that name can only be taken once
  # nothing but the empty directory is left to remove.
  defp wipe_derived_store!(store_dir, locks) do
    check_locks!(locks)
    Guard.ensure_restore_lock!(store_dir, name: derived_label(Path.basename(store_dir)))
    check_locks!(locks)
    File.rm_rf!(Path.join(store_dir, "index"))
    check_locks!(locks)
    File.rm_rf!(snapshots_dir(store_dir))
    Guard.sync_dir!(store_dir)
    check_locks!(locks)
    Guard.remove_lock_for_restore!(store_dir)
    check_locks!(locks)
    File.rm_rf!(store_dir)
    Guard.sync_dir!(Path.dirname(store_dir))
    :wiped
  end

  @doc """
  Restores or wipes all dirty derived index stores under `chain_dir`.
  Returns a map of `%{name => :clean | {:restored, slot} | :wiped}`.

  Takes the OS locks of all of them first, so it raises before changing anything
  if one is open.
  """
  def restore_derived!(chain_dir, canonical_ctx \\ nil) do
    with_derived_locks!(derived_store_dirs(chain_dir), [], fn locks ->
      restore_derived_locked!(chain_dir, locks, canonical_ctx)
    end)
  end

  defp restore_derived_locked!(chain_dir, locks, canonical_ctx \\ nil) do
    for {name, dir} <- derived_store_dirs(chain_dir), into: %{} do
      {name, restore_derived_store_locked!(dir, locks, canonical_ctx)}
    end
  end

  # --- internals ---------------------------------------------------------------

  # Called before each change a restore makes: without one of its locks, another
  # process may use the store.
  defp check_locks!(locks), do: Enum.each(locks, &Guard.check_os_lock!/1)

  defp rotate_checkpoint!(%KV{guard: guard} = kv, snaps_dir, sentinel_payload) do
    Guard.check!(guard)
    File.mkdir_p!(snaps_dir)

    staging = Path.join(snaps_dir, "staging")
    staging_tmp = Path.join(snaps_dir, "staging.tmp")
    primary = Path.join(snaps_dir, "primary")
    secondary = Path.join(snaps_dir, "secondary")

    clean_path!(staging, guard)
    clean_path!(staging_tmp, guard)
    Guard.sync_dir!(snaps_dir, guard)

    # 1. Create RocksDB checkpoint in staging (flushes memtables, hard-links SSTs,
    #    copies MANIFEST & CURRENT with fsync).
    :ok = KV.checkpoint(kv, staging)

    # 2. Write checksummed SNAPSHOT_OK sentinel (fsyncs file + staging dir,
    #    latching `guard` on any dir fsync failure), then fsync snaps_dir.
    sentinel_path = Path.join(staging, @sentinel)
    Guard.check!(guard)

    case Guard.write_atomic_synced(sentinel_path, encode_sentinel(sentinel_payload), guard) do
      :ok ->
        :ok

      {:error, err} ->
        StorageError.raise_and_latch!(
          guard,
          :snapshot,
          {:write_sentinel, err},
          "failed to write snapshot sentinel #{sentinel_path}: #{inspect(err)}"
        )
    end

    Guard.sync_dir!(snaps_dir, guard)

    # 3. Rotate primary -> secondary -> staging -> primary (each step + dir fsync).
    #    Only discard secondary when primary exists and will replace it: if primary
    #    is missing (e.g. after a prior crash between the renames), keep secondary so
    #    a complete rotated snapshot exists at every instant.
    if File.exists?(primary) do
      if File.exists?(secondary) do
        clean_path!(secondary, guard)
        Guard.sync_dir!(snaps_dir, guard)
      end

      rename_checked!(primary, secondary, guard)
      Guard.sync_dir!(snaps_dir, guard)
    end

    rename_checked!(staging, primary, guard)
    Guard.sync_dir!(snaps_dir, guard)
    :ok
  end

  defp do_restore!(chain_dir, locks, hot, cold) do
    snaps = snapshots_dir(chain_dir)

    # Pick the latest snapshot whose RocksDB is readable and whose meta["archive"]
    # agrees with SNAPSHOT_OK.
    {slot, snap_dir, sentinel, meta} = latest_verified_canonical!(snaps)
    ends = meta.ends
    wpruned = Map.get(meta, :wpruned, -1)
    rejected = rejected_slots!(snaps, slot)

    # Verify all hot and cold committed segments exist and are >= committed offsets
    # BEFORE touching the live index or truncating anything. A failure here is
    # archive corruption: it must halt loudly, never fall back to an older slot.
    Segments.verify_committed_dir!(hot, :outputs, Map.fetch!(ends, :outputs), 0)
    Segments.verify_committed_dir!(cold, :inputs, Map.fetch!(ends, :inputs), 0)
    Segments.verify_committed_dir!(cold, :witness, Map.fetch!(ends, :witness), wpruned + 1)

    # A clean store (`force: true`) has no flush.lock yet: make one durable before
    # the first mutation, so a crash mid-restore cannot leave a clean-looking store
    # without its index/.
    check_locks!(locks)
    Guard.ensure_restore_lock!(chain_dir, name: "canonical")

    # Must be durable before the truncation below, which invalidates these slots.
    retire_rejected_slots!(snaps, slot, rejected, locks)

    # Replace live index/ whole from a hard-linked clone of the snapshot.
    index_dir = Path.join(chain_dir, "index")
    replace_db_from_snapshot!(chain_dir, index_dir, snap_dir, locks)

    # Truncate append-only segments to exact snapshot-recorded offsets.
    check = fn -> check_locks!(locks) end
    Segments.truncate_dir!(hot, :outputs, Map.fetch!(ends, :outputs), 0, check)
    Segments.truncate_dir!(cold, :inputs, Map.fetch!(ends, :inputs), 0, check)
    Segments.truncate_dir!(cold, :witness, Map.fetch!(ends, :witness), wpruned + 1, check)

    # Remove any witness segments already marked pruned in the restored snapshot.
    for seg <- 0..wpruned//1 do
      check_locks!(locks)
      Segments.remove_offline!(cold, :witness, seg)
    end

    # Wipe ephemeral staging/ (pending blocks + ahead-of-tip headers).
    staging_db = Path.join(chain_dir, "staging")

    if File.exists?(staging_db) do
      check_locks!(locks)
      File.rm_rf!(staging_db)
      Guard.sync_dir!(chain_dir)
    end

    # Restore dirty derived stores (preferring a snapshot consistent with the
    # restored canonical tip, including falling back to :secondary before wiping)
    # and reconcile any clean derived store that ended up ahead of or diverged
    # from the restored canonical archive.
    derived = restore_and_reconcile_derived!(chain_dir, locks, index_dir, sentinel.tip)

    # A rescued staging checkpoint becomes primary before staging is cleaned: it is
    # the only valid snapshot on disk.
    if slot == :staging, do: promote_staging!(snaps, snap_dir, locks)

    # Clean any partial staging checkpoint left behind by a crash during rotation.
    clean_staging!(snaps, locks)

    # Release flush.lock after all files and directories are durable.
    check_locks!(locks)
    Guard.remove_lock_for_restore!(chain_dir)

    {:ok,
     %{
       slot: slot,
       tip: sentinel.tip,
       ends: ends,
       wpruned: wpruned,
       taken_at: sentinel.taken_at,
       derived: derived
     }}
  end

  defp restore_derived_against_canonical!(chain_dir, locks) do
    index_dir = Path.join(chain_dir, "index")

    if File.dir?(index_dir) and derived_store_dirs(chain_dir) != [] do
      case KV.open_readonly(index_dir, mode: :canonical) do
        {:ok, ro} ->
          try do
            case KV.get(ro, :meta, "archive") do
              {:ok, bin} ->
                meta = :erlang.binary_to_term(bin)
                {:ok, rec_bin} = KV.get(ro, :blocks, <<meta.tip::32>>)
                rec = :erlang.binary_to_term(rec_bin)
                tip = %{id: meta.tip, height: rec.height, hash: rec.hash}
                restore_and_reconcile_against_ro!(chain_dir, locks, ro, tip)

              :not_found ->
                restore_derived_locked!(chain_dir, locks)
            end
          after
            KV.close(ro)
          end

        {:error, _} ->
          restore_derived_locked!(chain_dir, locks)
      end
    else
      restore_derived_locked!(chain_dir, locks)
    end
  end

  defp restore_and_reconcile_derived!(chain_dir, locks, index_dir, canonical_tip) do
    if derived_store_dirs(chain_dir) == [] do
      %{}
    else
      {:ok, ro} = KV.open_readonly(index_dir, mode: :canonical)

      try do
        restore_and_reconcile_against_ro!(chain_dir, locks, ro, canonical_tip)
      after
        KV.close(ro)
      end
    end
  end

  defp restore_and_reconcile_against_ro!(chain_dir, locks, ro_canonical, canonical_tip) do
    canonical_ctx = {ro_canonical, canonical_tip}
    derived = restore_derived_locked!(chain_dir, locks, canonical_ctx)

    Enum.reduce(derived_store_dirs(chain_dir), derived, fn {name, dir}, acc ->
      cf = derived_cf_for_dir(dir)

      if cf != nil and
           not derived_consistent_with_canonical?(dir, cf, ro_canonical, canonical_tip) do
        Logger.warning(
          "reconciling derived:#{name} store at #{dir}: indexed tip is ahead of or absent from restored canonical archive (height #{canonical_tip.height})"
        )

        Map.put(acc, name, restore_derived_from_snapshot_or_wipe!(dir, locks, canonical_ctx))
      else
        acc
      end
    end)
  end

  defp derived_consistent_with_canonical?(store_dir, cf, ro_canonical, canonical_tip) do
    index_dir = Path.join(store_dir, "index")

    case KV.open_readonly(index_dir, mode: :derived, column_families: [cf]) do
      {:error, _} ->
        false

      {:ok, ro_derived} ->
        try do
          case KV.get(ro_derived, cf, "tip") do
            :not_found ->
              true

            {:ok, <<dh::32, dhash::binary-size(32)>>} ->
              dh <= canonical_tip.height and
                block_in_canonical_at_height?(ro_canonical, dhash, dh, canonical_tip)

            {:ok, _bad} ->
              false
          end
        after
          KV.close(ro_derived)
        end
    end
  end

  # Checks that the derived index's tip block exists in the restored canonical
  # archive at `height` (and matches `canonical_tip.hash` when at the tip
  # height). Note that `:blockhash`/`:blocks` retains disconnected side-fork
  # blocks, so a strictly-lower tip on an archived side fork still returns
  # `true` — that is safe because `Follower.rewind/5` only needs `Archive.block_id/2`
  # for that block and its ancestors to unwind back to the active chain on boot.
  # What must be rejected here are tips committed *after* the canonical snapshot
  # (absent from `:blockhash`), which would otherwise fail `Scripthash.disconnect/4`.
  defp block_in_canonical_at_height?(ro_canonical, hash, height, canonical_tip) do
    case KV.get(ro_canonical, :blockhash, hash) do
      {:ok, <<bid::32>>} ->
        case KV.get(ro_canonical, :blocks, <<bid::32>>) do
          {:ok, bin} ->
            rec = :erlang.binary_to_term(bin)
            rec.height == height and (height < canonical_tip.height or hash == canonical_tip.hash)

          :not_found ->
            false
        end

      _ ->
        false
    end
  rescue
    ArgumentError -> false
  end

  # The slots on disk preferred over `chosen`, all of which failed verification.
  # Raises if one cannot be told present or absent: `retire_rejected_slots!/4`
  # would leave it behind.
  defp rejected_slots!(snaps_dir, chosen) do
    for {slot, name} <- Enum.take_while(@slots, fn {slot, _} -> slot != chosen end),
        path = Path.join(snaps_dir, name),
        present?(snaps_dir, slot, path),
        do: {slot, path}
  end

  defp present?(snaps_dir, slot, path) do
    case File.lstat(path) do
      {:ok, _} -> true
      {:error, :enoent} -> false
      {:error, reason} -> raise_unavailable!(snaps_dir, slot, reason)
    end
  end

  # Left on disk, a rejected slot that became readable again (or whose `ends` are
  # covered by later appends) would be restored over segments holding other blocks,
  # and the next rotation would replace a good `secondary` with it. `chosen` is not
  # touched, so a crash here retries from it.
  defp retire_rejected_slots!(snaps_dir, chosen, rejected, locks) do
    for {slot, path} <- rejected do
      Logger.warning("removing rejected #{slot} snapshot #{path}: restoring from #{chosen}")
      check_locks!(locks)
      rm_rf_checked!(path, nil)
    end

    if rejected != [], do: Guard.sync_dir!(snaps_dir)
    :ok
  end

  # The first slot that passes sentinel, DB open and metadata checks. A slot that
  # fails without proof of damage raises at once, before anything was changed:
  # falling back would discard a snapshot that may be good. If no slot passes,
  # raises the failure of the first slot whose sentinel was valid (its message
  # lists the other slots' failures), or `:no_valid_snapshot`.
  defp latest_verified_canonical!(snaps_dir) do
    found =
      Enum.reduce_while(@slots, [], fn {slot_atom, slot_name}, failures ->
        with {:ok, ^slot_atom, dir, payload} <- check_slot(snaps_dir, slot_atom, slot_name),
             {:ok, meta} <- verify_canonical_snapshot(dir, payload) do
          {:halt, {:ok, {slot_atom, dir, payload, meta}, failures}}
        else
          {:error, reason} ->
            if not damaged?(Path.join(snaps_dir, slot_name), reason),
              do: raise_unavailable!(snaps_dir, slot_atom, reason)

            {:cont, [{slot_atom, reason} | failures]}
        end
      end)

    case found do
      {:ok, verified, []} ->
        verified

      {:ok, {slot, _, _, _} = verified, failures} ->
        Logger.warning(
          "falling back to #{slot} snapshot under #{snaps_dir}: #{format_failures(Enum.reverse(failures))}"
        )

        verified

      failures ->
        raise_no_verified_snapshot!(snaps_dir, Enum.reverse(failures))
    end
  end

  # Whether a slot's failure proves that the slot is damaged, incomplete or not a
  # canonical snapshot. Unknown failures do not.
  defp damaged?(dir, %StorageError{reason: {kind, _dir, reason}})
       when kind in [:snapshot_open_failed, :snapshot_read_failed],
       do: KV.damaged?(dir, reason)

  defp damaged?(_dir, %StorageError{reason: :missing_snapshot_meta}), do: true
  defp damaged?(_dir, %StorageError{reason: {:corrupt_snapshot_meta, _}}), do: true
  defp damaged?(_dir, %StorageError{reason: {:snapshot_meta_mismatch, _, _}}), do: true
  defp damaged?(_dir, %StorageError{reason: {:not_canonical_snapshot, _}}), do: true
  defp damaged?(_dir, reason), do: reason in @bad_sentinel

  defp raise_unavailable!(snaps_dir, slot, reason) do
    detail =
      case reason do
        %StorageError{message: message} -> message
        posix -> inspect(posix)
      end

    raise StorageError,
      source: :snapshot,
      reason: {:snapshot_unavailable, slot, reason},
      message:
        "cannot read the #{slot} snapshot under #{snaps_dir}, but the error does not prove " <>
          "that it is damaged (#{detail}). Nothing was changed: fix the cause (e.g. file " <>
          "ownership or mode, open-file limit, memory, a failing or detached disk) and retry"
  end

  defp raise_no_verified_snapshot!(snaps_dir, failures) do
    case Enum.find(failures, &match?({_slot, %StorageError{}}, &1)) do
      nil ->
        raise StorageError,
          source: :snapshot,
          reason: :no_valid_snapshot,
          message:
            "no valid snapshot found under #{snaps_dir}; cannot restore store — full resync from the network is required"

      {slot, err} ->
        others = List.keydelete(failures, slot, 0)

        raise %{
          err
          | message: "#{err.message}; no other usable snapshot: #{format_failures(others)}"
        }
    end
  end

  defp format_failures(failures) do
    Enum.map_join(failures, "; ", fn
      {slot, %StorageError{message: message}} -> "#{slot}: #{message}"
      {slot, reason} -> "#{slot}: no valid SNAPSHOT_OK (#{inspect(reason)})"
    end)
  end

  # Verifies that the snapshot RocksDB is readable and its meta["archive"] agrees
  # with SNAPSHOT_OK. Returns `{:ok, meta}` or `{:error, %StorageError{}}`.
  defp verify_canonical_snapshot(
         snap_dir,
         %{kind: :canonical, tip: %{id: _}, ends: _, wpruned: _} = sentinel
       ) do
    # Listed as well as opened: the restore lists the slot to clone it.
    with {:ok, _names} <- File.ls(snap_dir),
         {:ok, ro} <- KV.open_readonly(snap_dir, mode: :canonical) do
      try do
        verify_canonical_meta(snap_dir, sentinel, KV.get(ro, :meta, "archive"))
      rescue
        e in KV.Error ->
          snapshot_error(
            {:snapshot_read_failed, snap_dir, e.reason},
            "snapshot #{snap_dir} failed read-only verification: #{Exception.message(e)}"
          )
      after
        KV.close(ro)
      end
    else
      {:error, reason} ->
        snapshot_error(
          {:snapshot_open_failed, snap_dir, reason},
          "snapshot #{snap_dir} failed read-only verification: #{inspect(reason)}"
        )
    end
  end

  defp verify_canonical_snapshot(snap_dir, sentinel) do
    snapshot_error(
      {:not_canonical_snapshot, sentinel},
      "snapshot #{snap_dir} SNAPSHOT_OK sentinel does not describe a canonical store"
    )
  end

  defp verify_canonical_meta(snap_dir, _sentinel, :not_found) do
    snapshot_error(:missing_snapshot_meta, "snapshot #{snap_dir} is missing archive metadata")
  end

  defp verify_canonical_meta(snap_dir, sentinel, {:ok, bin}) do
    case :erlang.binary_to_term(bin) do
      %{tip: tip, ends: ends} = meta ->
        if tip == sentinel.tip.id and ends == sentinel.ends and
             Map.get(meta, :wpruned, -1) == sentinel.wpruned do
          {:ok, meta}
        else
          snapshot_error(
            {:snapshot_meta_mismatch, sentinel, meta},
            "snapshot #{snap_dir} metadata does not match SNAPSHOT_OK sentinel"
          )
        end

      other ->
        snapshot_error(
          {:corrupt_snapshot_meta, other},
          "snapshot #{snap_dir} has corrupt archive metadata"
        )
    end
  rescue
    e in ArgumentError ->
      snapshot_error(
        {:corrupt_snapshot_meta, e},
        "snapshot #{snap_dir} has corrupt archive metadata"
      )
  end

  defp snapshot_error(reason, message),
    do: {:error, %StorageError{source: :snapshot, reason: reason, message: message}}

  # Moves a rescued `snapshots/staging` into `primary`, whose unusable occupant
  # `retire_rejected_slots!/4` already removed.
  defp promote_staging!(snaps_dir, staging, locks) do
    primary = Path.join(snaps_dir, "primary")

    Logger.warning(
      "restored from #{staging} (no usable primary or secondary snapshot); promoting it to #{primary}"
    )

    check_locks!(locks)
    rename_checked!(staging, primary, nil)
    Guard.sync_dir!(snaps_dir)
  end

  # Replaces `live_dir` atomically with a fresh clone of `snap_dir`, leaving
  # `snap_dir` completely untouched so a crash mid-restore is idempotent.
  defp replace_db_from_snapshot!(parent_dir, live_dir, snap_dir, locks) do
    restore_tmp = live_dir <> ".restore"
    old_dir = live_dir <> ".old"

    check_locks!(locks)
    if File.exists?(restore_tmp), do: File.rm_rf!(restore_tmp)
    check_locks!(locks)
    if File.exists?(old_dir), do: File.rm_rf!(old_dir)
    Guard.sync_dir!(parent_dir)

    clone_rocksdb_dir!(snap_dir, restore_tmp, locks)
    Guard.sync_dir!(restore_tmp)
    Guard.sync_dir!(parent_dir)

    if File.exists?(live_dir) do
      check_locks!(locks)
      rename_checked!(live_dir, old_dir, nil)
      Guard.sync_dir!(parent_dir)
    end

    check_locks!(locks)
    rename_checked!(restore_tmp, live_dir, nil)
    Guard.sync_dir!(parent_dir)

    if File.exists?(old_dir) do
      check_locks!(locks)
      File.rm_rf!(old_dir)
      Guard.sync_dir!(parent_dir)
    end

    :ok
  end

  defp clone_rocksdb_dir!(src, dst, locks) do
    check_locks!(locks)
    File.mkdir_p!(dst)

    for name <- File.ls!(src),
        name != @sentinel and name != "LOCK" and not String.starts_with?(name, "LOG") do
      check_locks!(locks)
      src_path = Path.join(src, name)
      dst_path = Path.join(dst, name)

      if File.regular?(src_path) do
        if String.ends_with?(name, ".sst") or String.ends_with?(name, ".blob") do
          case :file.make_link(String.to_charlist(src_path), String.to_charlist(dst_path)) do
            :ok -> :ok
            {:error, _} -> copy_file_synced!(src_path, dst_path)
          end
        else
          copy_file_synced!(src_path, dst_path)
        end
      end
    end

    :ok
  end

  defp copy_file_synced!(src, dst) do
    data = File.read!(src)

    res =
      case :file.open(dst, [:write, :raw, :binary]) do
        {:ok, fd} ->
          try do
            with :ok <- :file.write(fd, data),
                 :ok <- :file.sync(fd) do
              :ok
            end
          after
            :file.close(fd)
          end

        err ->
          err
      end

    case res do
      :ok ->
        :ok

      err ->
        raise StorageError,
          source: :snapshot,
          reason: {:copy_failed, src, dst, err},
          message: "failed to copy #{src} to #{dst}: #{inspect(err)}"
    end
  end

  defp clean_staging!(snaps_dir, locks) do
    if File.dir?(snaps_dir) do
      removed? =
        Enum.reduce(["staging", "staging.tmp"], false, fn name, acc ->
          p = Path.join(snaps_dir, name)

          if File.exists?(p) do
            check_locks!(locks)
            File.rm_rf!(p)
            true
          else
            acc
          end
        end)

      if removed?, do: Guard.sync_dir!(snaps_dir)
    end

    :ok
  end

  defp clean_path!(path, guard) do
    Guard.check!(guard)
    if File.exists?(path), do: rm_rf_checked!(path, guard)
    :ok
  end

  defp rm_rf_checked!(path, guard) do
    case File.rm_rf(path) do
      {:ok, _} ->
        :ok

      {:error, reason, bad_path} ->
        StorageError.raise_and_latch!(
          guard,
          :snapshot,
          {:rm_rf_failed, bad_path, reason},
          "failed to remove #{bad_path}: #{inspect(reason)}"
        )
    end
  end

  defp rename_checked!(from, to, guard) do
    Guard.check!(guard)

    case File.rename(from, to) do
      :ok ->
        :ok

      {:error, reason} ->
        StorageError.raise_and_latch!(
          guard,
          :snapshot,
          {:rename_failed, from, to, reason},
          "failed to rename #{from} -> #{to}: #{inspect(reason)}"
        )
    end
  end

  # --- sentinel encoding / decoding --------------------------------------------

  defp encode_sentinel(map) do
    body = [@tag, <<@version>>, :erlang.term_to_binary(map)]
    IO.iodata_to_binary([body, Exnode.Crypto.Hash.hash256(body)])
  end

  defp read_sentinel(dir) do
    path = Path.join(dir, @sentinel)

    case File.read(path) do
      {:ok, bin} -> decode_sentinel(bin)
      {:error, reason} -> {:error, reason}
    end
  end

  defp decode_sentinel(bin) when is_binary(bin) and byte_size(bin) > 32 do
    body = binary_part(bin, 0, byte_size(bin) - 32)
    sum = binary_part(bin, byte_size(bin) - 32, 32)

    if Exnode.Crypto.Hash.hash256(body) != sum do
      {:error, :checksum}
    else
      case body do
        <<@tag, @version, data::binary>> ->
          try do
            {:ok, :erlang.binary_to_term(data)}
          rescue
            _ -> {:error, :undecodable}
          end

        _ ->
          {:error, :unknown_format}
      end
    end
  end

  defp decode_sentinel(_), do: {:error, :truncated}
end
