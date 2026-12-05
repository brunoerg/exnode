defmodule Exnode.Validation.Milestone do
  @moduledoc """
  Libbitcoin-inspired milestone representation and header-chain ancestry
  eligibility check.

  A milestone is an explicit `(hash, height)` pair identifying a block whose
  history is assumed consensus-valid when cryptographically authenticated
  against the selected header chain.

  Eligibility fails closed: a block qualifies for milestone synchronization
  only when *all* of the following hold:

  1. a milestone is configured
  2. `entry.height <= milestone.height`
  3. the milestone header is present in `HeaderIndex`, not marked `:failed`,
     and its height matches `milestone.height`
  4. the milestone belongs to the currently selected best header chain
     (`HeaderIndex.best/1`)
  5. `entry` is an actual ancestor of the milestone header

  Height alone is never sufficient. Both best-chain membership and ancestry
  checks use `HeaderIndex.ancestor/3`, which is O(1) via the seqlock-protected
  `heights` ETS table when the milestone lies on the best header chain.
  """

  alias Exnode.Chain.HeaderIndex, as: Index
  alias Exnode.Crypto.Hash

  @enforce_keys [:height, :hash]
  defstruct [:height, :hash]

  @type t :: %__MODULE__{
          height: non_neg_integer(),
          hash: <<_::256>>
        }

  @type decision :: :milestone | {:full, String.t()}

  @doc """
  Parses a milestone configuration into `{:ok, %Milestone{}}` or `{:error, reason}`.

  Accepted forms:
  * `%Milestone{height: h, hash: <<_::256>>}`
  * `%{height: h, hash: hex_or_32_bytes}` (also string keys `"height"` / `"hash"`)
  * `{hex_or_32_bytes, h}`
  * `"<64-hex-display-hash>:<height>"` (Libbitcoin format)

  Hex hashes are interpreted in standard Bitcoin display (big-endian) order
  and stored internally in wire (little-endian) byte order, matching
  `HeaderIndex` and `AssumeValid`.
  """
  @spec parse(term()) :: {:ok, t()} | {:error, term()}
  def parse(%__MODULE__{height: h, hash: <<_::256>>} = m)
      when is_integer(h) and h >= 0 do
    {:ok, m}
  end

  def parse(%{height: h, hash: hash}) do
    build(hash, h)
  end

  def parse(%{"height" => h, "hash" => hash}) do
    build(hash, h)
  end

  def parse({hash, h}) do
    build(hash, h)
  end

  def parse(spec) when is_binary(spec) do
    case String.split(String.trim(spec), ":", parts: 3) do
      [hex, height_str] ->
        case Integer.parse(height_str) do
          {h, ""} -> build(hex, h)
          _ -> {:error, {:invalid_height, height_str}}
        end

      _ ->
        {:error, {:invalid_format, spec}}
    end
  end

  def parse(other), do: {:error, {:invalid_milestone, other}}

  @doc "Like `parse/1`, raising `ArgumentError` on invalid input."
  @spec parse!(term()) :: t()
  def parse!(value) do
    case parse(value) do
      {:ok, m} ->
        m

      {:error, reason} ->
        raise ArgumentError, "invalid milestone configuration: #{inspect(reason)}"
    end
  end

  @doc "Formats a milestone as `<display_hex>:<height>`."
  @spec format(t()) :: String.t()
  def format(%__MODULE__{height: h, hash: hash}), do: "#{Hash.to_hex(hash)}:#{h}"

  @doc """
  Decides whether `entry` qualifies for milestone synchronization under
  `milestone` and the live `HeaderIndex`.

  Returns `:milestone` or `{:full, reason}`. Always fails closed when
  eligibility cannot be established.
  """
  @spec decide(t() | nil, Index.t(), Index.Entry.t()) :: decision()
  def decide(nil, _idx, _entry), do: {:full, "no milestone configured"}

  def decide(%__MODULE__{height: mh, hash: mhash}, %Index{} = idx, %Index.Entry{} = entry) do
    cond do
      entry.height > mh ->
        {:full, "block height above milestone height"}

      true ->
        case Index.lookup(idx, mhash) do
          nil ->
            {:full, "milestone header not in header index"}

          %Index.Entry{status: :failed} ->
            {:full, "milestone header marked failed"}

          %Index.Entry{height: actual_h} when actual_h != mh ->
            {:full, "milestone height mismatch"}

          %Index.Entry{} = ms_entry ->
            best = Index.best(idx)

            cond do
              best == nil ->
                {:full, "no best header selected"}

              best.height < mh or not same?(Index.ancestor(idx, best, mh), ms_entry) ->
                {:full, "milestone not on best header chain"}

              not same?(Index.ancestor(idx, ms_entry, entry.height), entry) ->
                {:full, "block not an ancestor of milestone"}

              true ->
                :milestone
            end
        end
    end
  end

  defp build(hash, h) when is_integer(h) and h >= 0 do
    case decode_hash(hash) do
      {:ok, bin} -> {:ok, %__MODULE__{height: h, hash: bin}}
      {:error, _} = err -> err
    end
  end

  defp build(_hash, h), do: {:error, {:invalid_height, h}}

  defp decode_hash(<<_::256>> = bin), do: {:ok, bin}

  defp decode_hash(hex) when is_binary(hex) and byte_size(hex) == 64 do
    case Base.decode16(hex, case: :mixed) do
      {:ok, bytes} when byte_size(bytes) == 32 ->
        {:ok, Hash.from_hex(hex)}

      _ ->
        {:error, {:invalid_hash, hex}}
    end
  end

  defp decode_hash(other), do: {:error, {:invalid_hash, other}}

  defp same?(%Index.Entry{hash: h}, %Index.Entry{hash: h}), do: true
  defp same?(_, _), do: false
end
