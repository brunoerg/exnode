defmodule Exnode.P2P.OutboundRotation do
  @moduledoc """
  Pure decision logic for stale-tip detection, extra outbound full-relay
  eviction, and extra block-relay-only peer rotation.

  Port of Core v32.1 `net_processing.cpp` (`TipMayBeStale`, `CanDirectFetch`,
  `EvictExtraOutboundPeers`, `CheckForStaleTipAndEvictPeers`) and `net.cpp`
  (`GetExtraFullOutboundCount`, `GetExtraBlockRelayCount`,
  `MultipleManualOrFullOutboundConns`).

  This module is pure and clock-free: callers pass a flat list of peer
  candidate maps and explicit wall-clock / monotonic timestamps so every
  boundary can be tested deterministically.
  """

  @type candidate :: %{
          pid: term(),
          id: pos_integer(),
          type: atom(),
          ready: boolean(),
          evicting: boolean(),
          network: atom(),
          connected_s: integer(),
          last_block_time: integer(),
          last_block_announcement: integer(),
          chain_sync_protect: boolean()
        }

  # net_processing.cpp
  @stale_check_interval_s 10 * 60
  @extra_peer_check_interval_s 45
  @minimum_connect_time_s 30
  # net.h EXTRA_BLOCK_RELAY_ONLY_PEER_INTERVAL
  @extra_block_relay_interval_s 5 * 60

  @spec stale_check_interval_s() :: pos_integer()
  def stale_check_interval_s, do: @stale_check_interval_s

  @spec extra_peer_check_interval_s() :: pos_integer()
  def extra_peer_check_interval_s, do: @extra_peer_check_interval_s

  @spec minimum_connect_time_s() :: pos_integer()
  def minimum_connect_time_s, do: @minimum_connect_time_s

  @spec extra_block_relay_interval_s() :: pos_integer()
  def extra_block_relay_interval_s, do: @extra_block_relay_interval_s

  @doc """
  Core `PeerManagerImpl::TipMayBeStale` (`net_processing.cpp`):
  true when the active tip has not updated for more than `3 * pow_target_spacing`
  seconds and no blocks are currently in flight.
  """
  @spec tip_may_be_stale?(integer(), integer(), pos_integer(), boolean()) :: boolean()
  def tip_may_be_stale?(last_tip_update, now_s, pow_target_spacing, any_blocks_in_flight?) do
    not any_blocks_in_flight? and last_tip_update < now_s - pow_target_spacing * 3
  end

  @doc """
  Core `PeerManagerImpl::CanDirectFetch` (`net_processing.cpp`):
  true when the active tip's block timestamp is within `20 * pow_target_spacing`
  seconds of `now_s`. Used to enable periodic extra block-relay peers once
  initial sync has caught up near the tip.
  """
  @spec can_direct_fetch?(integer(), integer(), pos_integer()) :: boolean()
  def can_direct_fetch?(tip_time, now_s, pow_target_spacing) do
    tip_time > now_s - pow_target_spacing * 20
  end

  @doc """
  Core `CConnman::GetExtraFullOutboundCount` (`net.cpp`):
  number of ready, non-evicting `:outbound_full_relay` peers over `max_full`.
  """
  @spec extra_full_outbound_count([candidate()], non_neg_integer()) :: non_neg_integer()
  def extra_full_outbound_count(candidates, max_full),
    do: extra_count(candidates, :outbound_full_relay, max_full)

  @doc """
  Core `CConnman::GetExtraBlockRelayCount` (`net.cpp`):
  number of ready, non-evicting `:block_relay` peers over `max_block`.
  """
  @spec extra_block_relay_count([candidate()], non_neg_integer()) :: non_neg_integer()
  def extra_block_relay_count(candidates, max_block),
    do: extra_count(candidates, :block_relay, max_block)

  @doc """
  Core `PeerManagerImpl::EvictExtraOutboundPeers` (block-relay-only half):

  When `extra_block_relay_count(candidates, max_block) > 0`, compares the two
  youngest (highest `id`) non-evicting `:block_relay` peers:
  * evicts the youngest by default;
  * if the youngest delivered a block more recently (`last_block_time` strictly
    greater than the second-youngest), evicts the second-youngest instead
    (promoting the useful extra peer).

  The chosen candidate is evicted only if it has been connected for at least
  `min_connect_time_s` (`>=`) and has no blocks in flight (`in_flight_peers`).
  Returns `{:evict, pid}` or `:none`.

  Options:
  * `:min_connect_time_s` — minimum connection age in seconds (default `30`).
  * `:in_flight_peers` — `MapSet` of peer PIDs with blocks in flight (default empty).
  """
  @spec select_extra_block_relay_to_evict([candidate()], non_neg_integer(), integer(), keyword()) ::
          {:evict, term()} | :none
  def select_extra_block_relay_to_evict(candidates, max_block, now_mono_s, opts \\ []) do
    min_connect_time_s = Keyword.get(opts, :min_connect_time_s, @minimum_connect_time_s)
    in_flight_peers = Keyword.get(opts, :in_flight_peers, MapSet.new())

    with true <- extra_block_relay_count(candidates, max_block) > 0,
         %{pid: pid, connected_s: connected_s} <- youngest_block_relay_candidate(candidates),
         true <- now_mono_s - connected_s >= min_connect_time_s,
         false <- MapSet.member?(in_flight_peers, pid) do
      {:evict, pid}
    else
      _ -> :none
    end
  end

  @doc """
  Core `PeerManagerImpl::EvictExtraOutboundPeers` (outbound-full-relay half):

  When `extra_full_outbound_count(candidates, max_full) > 0`, picks the
  non-evicting `:outbound_full_relay` peer that:
  * is not protected by chain-sync protection (`chain_sync_protect == false`),
  * is not the sole `:outbound_full_relay` / `:manual` connection on its
    network (Core `MultipleManualOrFullOutboundConns`),
  * has the oldest `last_block_announcement`, breaking ties by highest `id`
    (most recent connection).

  The chosen peer is evicted only if it has been connected strictly longer than
  `min_connect_time_s` (`>`) and has no blocks in flight (`in_flight_peers`).
  Returns `{:evict, pid}` or `:none`.

  Options:
  * `:min_connect_time_s` — minimum connection age in seconds (default `30`).
  * `:in_flight_peers` — `MapSet` of peer PIDs with blocks in flight (default empty).
  """
  @spec select_extra_full_outbound_to_evict(
          [candidate()],
          non_neg_integer(),
          integer(),
          keyword()
        ) :: {:evict, term()} | :none
  def select_extra_full_outbound_to_evict(candidates, max_full, now_mono_s, opts \\ []) do
    min_connect_time_s = Keyword.get(opts, :min_connect_time_s, @minimum_connect_time_s)
    in_flight_peers = Keyword.get(opts, :in_flight_peers, MapSet.new())

    with true <- extra_full_outbound_count(candidates, max_full) > 0,
         %{pid: pid, connected_s: connected_s} <- worst_full_outbound_candidate(candidates),
         true <- now_mono_s - connected_s > min_connect_time_s,
         false <- MapSet.member?(in_flight_peers, pid) do
      {:evict, pid}
    else
      _ -> :none
    end
  end

  defp extra_count(candidates, type, limit) do
    n = Enum.count(candidates, &(&1.type == type and &1.ready and not &1.evicting))
    max(n - limit, 0)
  end

  defp youngest_block_relay_candidate(candidates) do
    candidates
    |> Enum.filter(&(&1.type == :block_relay and not &1.evicting))
    |> Enum.sort_by(& &1.id, :desc)
    |> case do
      [youngest, next_youngest | _] ->
        if youngest.last_block_time > next_youngest.last_block_time,
          do: next_youngest,
          else: youngest

      [only] ->
        only

      [] ->
        nil
    end
  end

  defp worst_full_outbound_candidate(candidates) do
    net_counts = manual_or_full_network_counts(candidates)

    candidates
    |> Enum.filter(fn c ->
      c.type == :outbound_full_relay and
        not c.evicting and
        not c.chain_sync_protect and
        Map.get(net_counts, c.network, 0) >= 2
    end)
    |> Enum.min_by(&{&1.last_block_announcement, -&1.id}, fn -> nil end)
  end

  defp manual_or_full_network_counts(candidates) do
    for(
      c <- candidates,
      c.type in [:outbound_full_relay, :manual] and not c.evicting,
      do: c.network
    )
    |> Enum.frequencies()
  end
end
