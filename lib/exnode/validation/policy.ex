defmodule Exnode.Validation.Policy do
  @moduledoc """
  Centralized block validation policy combining `sync_mode` (`:full` or
  `:milestone`), `Exnode.Validation.Milestone`, and `Exnode.Validation.AssumeValid`.

  All validation-mode decisions pass through this module so milestone
  conditionals are never scattered across unrelated subsystems.
  """

  alias Exnode.ChainParams
  alias Exnode.Chain.HeaderIndex, as: Index
  alias Exnode.Validation.{AssumeValid, Milestone}

  defstruct sync_mode: :full,
            milestone: nil,
            assume_valid: nil,
            prune_keep: nil,
            milestone_skip_witness: false

  @type sync_mode :: :full | :milestone

  @type t :: %__MODULE__{
          sync_mode: sync_mode(),
          milestone: Milestone.t() | nil,
          assume_valid: <<_::256>> | nil,
          prune_keep: non_neg_integer() | nil,
          milestone_skip_witness: boolean()
        }

  @type block_policy ::
          :milestone
          | {:full, scripts: :defer | false, reason: String.t()}

  @doc """
  Builds a `%Policy{}` from keyword `opts` and `%ChainParams{}`.

  Option precedence: explicit `opts` override `Application.get_env(:exnode, ...)`,
  which defaults to `sync_mode: :full, milestone: nil`.

  No hardcoded default milestone is ever supplied: `sync_mode: :milestone`
  requires an explicitly configured valid milestone or raises `ArgumentError`.
  """
  @spec new(keyword(), ChainParams.t()) :: t()
  def new(opts, %ChainParams{} = params) do
    raw_mode =
      case Keyword.fetch(opts, :sync_mode) do
        {:ok, nil} -> Application.get_env(:exnode, :sync_mode, :full)
        {:ok, v} -> v
        :error -> Application.get_env(:exnode, :sync_mode, :full)
      end

    sync_mode = parse_sync_mode!(raw_mode)

    raw_milestone =
      case Keyword.fetch(opts, :milestone) do
        {:ok, nil} -> Application.get_env(:exnode, :milestone)
        {:ok, v} -> v
        :error -> Application.get_env(:exnode, :milestone)
      end

    milestone =
      case {sync_mode, raw_milestone} do
        {:milestone, nil} ->
          raise ArgumentError,
                "sync_mode: :milestone requires an explicit :milestone (%{height: h, hash: hex} or \"<hash>:<height>\")"

        {:milestone, value} ->
          Milestone.parse!(value)

        {:full, nil} ->
          nil

        {:full, value} ->
          # Validate format early so misconfigurations are caught, but never
          # activate milestone bypass while sync_mode is :full.
          _ = Milestone.parse!(value)
          nil
      end

    assume_valid = AssumeValid.resolve(Keyword.get(opts, :assume_valid), params)

    prune_keep =
      if Keyword.get(opts, :prune_witness, false) do
        keep =
          case Keyword.get(opts, :prune_keep) do
            nil -> 288
            v -> v
          end

        unless is_integer(keep) and keep >= 0 do
          raise ArgumentError,
                "invalid prune_keep #{inspect(keep)}; expected non-negative integer"
        end

        keep
      else
        nil
      end

    skip_witness =
      case Keyword.fetch(opts, :milestone_skip_witness) do
        {:ok, nil} ->
          Application.get_env(:exnode, :milestone_skip_witness, false)

        {:ok, v} when is_boolean(v) ->
          v

        {:ok, other} ->
          raise ArgumentError,
                "invalid milestone_skip_witness #{inspect(other)}; expected boolean"

        :error ->
          Application.get_env(:exnode, :milestone_skip_witness, false)
      end

    if skip_witness do
      unless sync_mode == :milestone do
        raise ArgumentError, "milestone_skip_witness requires sync_mode: :milestone"
      end

      unless is_integer(prune_keep) do
        raise ArgumentError, "milestone_skip_witness requires prune_witness: true"
      end
    end

    %__MODULE__{
      sync_mode: sync_mode,
      milestone: milestone,
      assume_valid: assume_valid,
      prune_keep: prune_keep,
      milestone_skip_witness: skip_witness
    }
  end

  @doc """
  Returns the validation policy for `entry` against the live `HeaderIndex`.

  * `:milestone` — block is a verified ancestor of the configured milestone on
    the selected best header chain; authenticate block and reconstruct state
    without executing historical consensus checks or scripts.
  * `{:full, scripts: :defer | false, reason: reason}` — execute full consensus
    validation (with scripts skipped only when `AssumeValid.decide/4 == :skip`).
  """
  @spec for_block(t(), Index.t(), Index.Entry.t(), ChainParams.t()) :: block_policy()
  def for_block(
        %__MODULE__{sync_mode: :milestone, milestone: %Milestone{} = ms} = policy,
        %Index{} = idx,
        %Index.Entry{} = entry,
        %ChainParams{} = params
      ) do
    case Milestone.decide(ms, idx, entry) do
      :milestone ->
        :milestone

      {:full, ms_reason} ->
        full_policy(policy.assume_valid, idx, entry, params, ms_reason)
    end
  end

  def for_block(
        %__MODULE__{sync_mode: :full, assume_valid: av},
        %Index{} = idx,
        %Index.Entry{} = entry,
        %ChainParams{} = params
      ) do
    full_policy(av, idx, entry, params, "sync_mode=full")
  end

  @doc "Convenience predicate returning true iff `entry` currently qualifies for `:milestone`."
  @spec milestone_eligible?(t(), Index.t(), Index.Entry.t()) :: boolean()
  def milestone_eligible?(
        %__MODULE__{sync_mode: :milestone, milestone: %Milestone{} = ms},
        %Index{} = idx,
        %Index.Entry{} = entry
      ) do
    Milestone.decide(ms, idx, entry) == :milestone
  end

  def milestone_eligible?(%__MODULE__{}, _idx, _entry), do: false

  @doc """
  True iff `entry` qualifies for opt-in `MSG_BLOCK` (stripped witness download)
  under `--sync-mode milestone --prune-witness --milestone-skip-witness`.

  Strictly enforces BOTH:
  1. All five `Milestone.decide/3` cryptographic ancestry invariants hold.
  2. `entry.height <= milestone.height - prune_keep`, preserving the final
     `prune_keep` (default 288) blocks leading into the milestone with full
     witnesses so `NODE_NETWORK_LIMITED` (BIP159) and shallow reorgs near the
     milestone remain intact.
  """
  @spec skip_witness?(t(), Index.t(), Index.Entry.t()) :: boolean()
  def skip_witness?(
        %__MODULE__{
          sync_mode: :milestone,
          milestone_skip_witness: true,
          prune_keep: keep,
          milestone: %Milestone{} = ms
        },
        %Index{} = idx,
        %Index.Entry{} = entry
      )
      when is_integer(keep) and keep >= 0 do
    entry.height <= ms.height - keep and Milestone.decide(ms, idx, entry) == :milestone
  end

  def skip_witness?(%__MODULE__{}, _idx, _entry), do: false

  defp full_policy(av, idx, entry, params, mode_reason) do
    case AssumeValid.decide(av, idx, entry, params) do
      :skip -> {:full, scripts: false, reason: mode_reason}
      {:check, av_reason} -> {:full, scripts: :defer, reason: "#{mode_reason}; #{av_reason}"}
    end
  end

  defp parse_sync_mode!(:full), do: :full
  defp parse_sync_mode!(:milestone), do: :milestone
  defp parse_sync_mode!("full"), do: :full
  defp parse_sync_mode!("milestone"), do: :milestone

  defp parse_sync_mode!(other) do
    raise ArgumentError, "invalid sync_mode #{inspect(other)}; expected :full or :milestone"
  end
end
