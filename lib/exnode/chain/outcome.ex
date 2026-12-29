defmodule Exnode.Chain.Outcome do
  @moduledoc """
  Single source of truth for classifying block validation outcomes across
  `Exnode.Chain.State`, `Exnode.Shadow.Monitor`, and `Exnode.P2P.Peer.BlockSync`.

  Every decision function here is pure and total over validation result kinds:
  * `:consensus` — deterministic Bitcoin consensus invalidity (invalidate header,
    cross-check with shadow when non-duplicate, punish non-compact sender).
  * `:mutated` — wire/merkle/witness malleation (do NOT invalidate header, do NOT
    report as consensus rejection to shadow, punish non-compact sender).
  * `:crash` / `:local` — local bug or kernel API error (quarantine locally,
    do NOT invalidate header, do NOT report to shadow, NEVER punish peer).
  * `:quarantined` — already quarantined locally (do NOT invalidate, do NOT
    report to shadow, NEVER punish peer).
  * `:invalid_header` / `:invalid_prev` / `:missing_prev` — header-level
    consensus failures (punish peer; already handled by `Headers`).
  * `:cached_invalid` — descendant of a previously failed header (punish
    outbound non-compact peers only, matching Core `MaybePunishNodeForBlock`).
  * `:time_future` / `:header_low_work` — transient header rejections (clock
    skew, not enough chainwork yet): the same header may be valid later, so do
    NOT invalidate it, do NOT report to shadow, NEVER punish peer.

  `kinds/0` and `stages/0` are the canonical domains. The Lean 4 exporter
  (`mix exnode.export_formal_tables`) evaluates every table over them. An
  invalidating, quarantine or shadow-reportable kind absent from `kinds/0`
  does not compile.
  """

  @type kind ::
          :consensus
          | :mutated
          | :crash
          | :local
          | :quarantined
          | :invalid_header
          | :invalid_prev
          | :missing_prev
          | :cached_invalid
          | :time_future
          | :header_low_work

  @type stage :: :check_block | :contextual | :connect

  @type peer_disposition :: :misbehaving | :ignore

  @kinds [
    :consensus,
    :mutated,
    :crash,
    :local,
    :quarantined,
    :invalid_header,
    :invalid_prev,
    :missing_prev,
    :cached_invalid,
    :time_future,
    :header_low_work
  ]
  @stages [:check_block, :contextual, :connect]

  @invalidating_kinds [:consensus, :invalid_header, :invalid_prev, :missing_prev]
  @quarantine_kinds [:crash, :local]
  @shadow_reportable_kinds [:consensus, :invalid_header]

  # A kind outside @kinds would escape the exported Lean tables and their proofs.
  for {name, subset} <- [
        invalidating_kinds: @invalidating_kinds,
        quarantine_kinds: @quarantine_kinds,
        shadow_reportable_kinds: @shadow_reportable_kinds
      ],
      unknown = subset -- @kinds,
      unknown != [] do
    raise ArgumentError, "@#{name} has kind(s) missing from @kinds: #{inspect(unknown)}"
  end

  @doc "Every canonical validation result kind."
  @spec kinds() :: [kind()]
  def kinds, do: @kinds

  @doc "Every validation stage."
  @spec stages() :: [stage()]
  def stages, do: @stages

  @doc """
  True iff a failure of `kind` at `stage` proves the block hash itself is
  permanently consensus-invalid and its header should be marked `:failed`.

  Matches Core `ProcessNewBlock` (CVE-2012-2459 protection): a `CheckBlock`
  failure NEVER marks a header `:failed`, so any unknown block malleability
  cannot permanently poison a valid block hash.
  """
  @spec header_invalidation?(stage(), kind() | atom()) :: boolean()
  def header_invalidation?(:check_block, _kind), do: false

  def header_invalidation?(stage, kind)
      when stage in [:contextual, :connect] and kind in @invalidating_kinds,
      do: true

  def header_invalidation?(_stage, _kind), do: false

  @doc "True iff `kind` represents a local validation/kernel error requiring quarantine."
  @spec quarantine?(kind() | atom()) :: boolean()
  def quarantine?(kind) when kind in @quarantine_kinds, do: true
  def quarantine?(_), do: false

  @doc """
  True iff a rejection of `kind` should be sent to `Exnode.Shadow.Monitor` as
  a consensus rejection.

  Duplicate checks (e.g. a mutated copy of the current tip), `:mutated`
  malleations, and local `:crash`/`:local`/`:quarantined` outcomes must NEVER
  be reported as consensus rejections to the shadow validator, or an attacker
  can remotely trigger a false `:rejected_but_shadow_valid` divergence halt.
  """
  @spec shadow_reportable_rejection?(kind() | atom(), boolean()) :: boolean()
  def shadow_reportable_rejection?(_kind, true), do: false

  def shadow_reportable_rejection?(kind, false) when kind in @shadow_reportable_kinds,
    do: true

  def shadow_reportable_rejection?(_, false), do: false

  @doc "Core `MaybePunishNodeForBlock`: peer disposition for a rejected block."
  @spec peer_action(kind() | atom(), boolean(), boolean()) :: peer_disposition()
  def peer_action(kind, _inbound?, _via_compact?)
      when kind in [:crash, :local, :quarantined],
      do: :ignore

  def peer_action(kind, _inbound?, via_compact?) when kind in [:consensus, :mutated],
    do: if(via_compact?, do: :ignore, else: :misbehaving)

  def peer_action(kind, _inbound?, _via_compact?)
      when kind in [:invalid_header, :invalid_prev, :missing_prev],
      do: :misbehaving

  def peer_action(:cached_invalid, inbound?, via_compact?),
    do: if(inbound? or via_compact?, do: :ignore, else: :misbehaving)

  def peer_action(_other, _inbound?, _via_compact?), do: :ignore
end
