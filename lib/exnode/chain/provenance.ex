defmodule Exnode.Chain.Provenance do
  @moduledoc """
  Durable canonical validation provenance persisted under `:meta` key
  `"validation_provenance"`.

  Distinguishes fully validated history from milestone-assumed history on the
  selected canonical chain:

  * Written atomically inside the same synced RocksDB `WriteBatch` as
    `Archive.flush/3` and `Archive.disconnect_tip/2`, so it is always
    consistent with canonical commits, snapshots, and `mix exnode.restore`.
  * Preserved across restarts: switching back to `sync_mode: :full` never
    erases historical `assumed_ranges` or falsely implies full validation
    from genesis.
  * Trimmed automatically on `disconnect_tip` if a reorganization crosses
    below an assumed-valid height.
  """

  alias Exnode.Crypto.Hash
  alias Exnode.StorageError
  alias Exnode.Store.KV
  alias Exnode.Validation.Milestone

  @meta_key "validation_provenance"
  @version 1

  @type assumed_range :: %{
          from: non_neg_integer(),
          to: non_neg_integer(),
          milestone_hash: <<_::256>>,
          milestone_height: non_neg_integer(),
          witness_omitted: boolean()
        }

  @type t :: %{
          version: pos_integer(),
          assumed_ranges: [assumed_range()],
          max_assumed_height: non_neg_integer() | nil,
          milestone_blocks: non_neg_integer(),
          witness_omitted_blocks: non_neg_integer(),
          full_blocks: non_neg_integer()
        }

  @doc "The canonical `:meta` key used to persist validation provenance."
  def meta_key, do: @meta_key

  @doc "Empty provenance for a fresh or fully validated store."
  @spec empty() :: t()
  def empty do
    %{
      version: @version,
      assumed_ranges: [],
      max_assumed_height: nil,
      milestone_blocks: 0,
      witness_omitted_blocks: 0,
      full_blocks: 0
    }
  end

  @doc "Loads persisted provenance from canonical `kv`, or returns `empty/0` if absent."
  @spec load(KV.t()) :: t()
  def load(%KV{} = kv) do
    case KV.get(kv, :meta, @meta_key) do
      :not_found ->
        empty()

      {:ok, bin} ->
        decode!(bin, kv.guard)
    end
  end

  @doc "Lock-free provenance read through a committed `Exnode.Archive` reader."
  @spec from_reader(Exnode.Archive.t()) :: t()
  def from_reader(%Exnode.Archive{kv: %KV{} = kv}), do: load(kv)

  @doc "Returns a canonical KV `{:put, :meta, key, bin}` op for atomic commit/disconnect."
  @spec encode_op(t()) :: {:put, :meta, binary(), binary()}
  def encode_op(%{version: @version} = prov) do
    {:put, :meta, @meta_key, :erlang.term_to_binary(prov)}
  end

  @doc "True iff no blocks on the current canonical chain relied on milestone assumptions."
  @spec fully_validated?(t()) :: boolean()
  def fully_validated?(%{assumed_ranges: []}), do: true
  def fully_validated?(%{assumed_ranges: [_ | _]}), do: false

  @doc "Records a newly connected block at `height` under `:full` or `:milestone`."
  @spec record(t(), non_neg_integer(), :full | :milestone, Milestone.t() | nil, keyword()) :: t()
  def record(prov, height, mode, milestone, opts \\ [])

  def record(prov, _height, :full, _milestone, _opts) do
    %{prov | full_blocks: prov.full_blocks + 1}
  end

  def record(prov, height, :milestone, %Milestone{hash: mhash, height: mheight}, opts) do
    wit_omitted = Keyword.get(opts, :witness_omitted, false) == true
    ranges = append_range(prov.assumed_ranges, height, mhash, mheight, wit_omitted)
    max_h = max(prov.max_assumed_height || 0, height)
    prev_omitted = Map.get(prov, :witness_omitted_blocks, 0)

    %{
      prov
      | assumed_ranges: ranges,
        max_assumed_height: max_h,
        milestone_blocks: prov.milestone_blocks + 1,
        witness_omitted_blocks: prev_omitted + if(wit_omitted, do: 1, else: 0)
    }
  end

  @doc """
  Trims provenance after disconnecting blocks above `new_tip_height`.
  Recomputes `max_assumed_height`, `milestone_blocks`, and `full_blocks`
  so reorganizations crossing a milestone keep provenance exact.
  """
  @spec trim_above(t(), non_neg_integer()) :: t()
  def trim_above(prov, new_tip_height) when is_integer(new_tip_height) and new_tip_height >= 0 do
    ranges =
      prov.assumed_ranges
      |> Enum.flat_map(fn
        %{from: from} when from > new_tip_height ->
          []

        %{to: to} = r when to > new_tip_height ->
          [%{r | to: new_tip_height}]

        r ->
          [r]
      end)

    max_h =
      case List.last(ranges) do
        nil -> nil
        %{to: to} -> to
      end

    ms_blocks = Enum.reduce(ranges, 0, fn %{from: f, to: t}, acc -> acc + (t - f + 1) end)

    omitted_blocks =
      Enum.reduce(ranges, 0, fn r, acc ->
        if Map.get(r, :witness_omitted, false), do: acc + (r.to - r.from + 1), else: acc
      end)

    full_blocks = max(new_tip_height - ms_blocks, 0)

    %{
      prov
      | assumed_ranges: ranges,
        max_assumed_height: max_h,
        milestone_blocks: ms_blocks,
        witness_omitted_blocks: omitted_blocks,
        full_blocks: full_blocks
    }
  end

  @doc "Human-readable warning string when the store contains assumed history, or nil."
  @spec warning(t()) :: String.t() | nil
  def warning(%{assumed_ranges: []}), do: nil

  def warning(%{max_assumed_height: max_h, milestone_blocks: ms_n} = prov) do
    omitted = Map.get(prov, :witness_omitted_blocks, 0)

    wit_note =
      if omitted > 0,
        do: " (#{omitted} with witness downloads skipped via MSG_BLOCK)",
        else: ""

    "Store contains #{ms_n} milestone-assumed historical block(s) up to height #{max_h}#{wit_note} " <>
      "(historical consensus validity was assumed, not independently verified from genesis)."
  end

  @doc "Formats provenance with display hex hashes for diagnostics/status."
  @spec to_map(t()) :: map()
  def to_map(prov) do
    %{
      fully_validated: fully_validated?(prov),
      max_assumed_height: prov.max_assumed_height,
      milestone_blocks: prov.milestone_blocks,
      witness_omitted_blocks: Map.get(prov, :witness_omitted_blocks, 0),
      full_blocks: prov.full_blocks,
      assumed_ranges:
        Enum.map(prov.assumed_ranges, fn r ->
          %{
            from: r.from,
            to: r.to,
            milestone_hash: Hash.to_hex(r.milestone_hash),
            milestone_height: r.milestone_height,
            witness_omitted: Map.get(r, :witness_omitted, false)
          }
        end)
    }
  end

  defp append_range([], height, mhash, mheight, wit_omitted) do
    [
      %{
        from: height,
        to: height,
        milestone_hash: mhash,
        milestone_height: mheight,
        witness_omitted: wit_omitted
      }
    ]
  end

  defp append_range(ranges, height, mhash, mheight, wit_omitted) do
    case List.last(ranges) do
      %{to: prev_to, milestone_hash: ^mhash, milestone_height: ^mheight} = last
      when prev_to == height - 1 ->
        if Map.get(last, :witness_omitted, false) == wit_omitted do
          List.replace_at(ranges, -1, %{last | to: height})
        else
          ranges ++
            [
              %{
                from: height,
                to: height,
                milestone_hash: mhash,
                milestone_height: mheight,
                witness_omitted: wit_omitted
              }
            ]
        end

      _ ->
        ranges ++
          [
            %{
              from: height,
              to: height,
              milestone_hash: mhash,
              milestone_height: mheight,
              witness_omitted: wit_omitted
            }
          ]
    end
  end

  defp decode!(bin, guard) do
    case :erlang.binary_to_term(bin, [:safe]) do
      %{
        version: @version,
        assumed_ranges: ranges,
        max_assumed_height: _,
        milestone_blocks: ms,
        full_blocks: full
      } = prov
      when is_list(ranges) and is_integer(ms) and is_integer(full) ->
        Map.put_new(prov, :witness_omitted_blocks, 0)

      other ->
        StorageError.raise_and_latch!(
          guard,
          :archive,
          {:corrupt_provenance, other},
          "corrupt validation_provenance metadata record"
        )
    end
  rescue
    e in ArgumentError ->
      StorageError.raise_and_latch!(
        guard,
        :archive,
        {:corrupt_provenance, e},
        "corrupt validation_provenance metadata term"
      )
  end
end
