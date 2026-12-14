defmodule Exnode.P2P.BanList do
  @moduledoc """
  Manual peer ban table and Core-compatible `banlist.json` persistence
  (Core `BanMan` / `CBanDB`: `banman.cpp`, `addrdb.cpp`, `net_types.cpp`).

  Distinct from `Exnode.P2P.Discouraged` (`discouraged.dat`, automatic 24 h
  per-IP misbehavior discouragement): manual bans support IPv4/IPv6 CIDR
  subnets and single Tor v3 `.onion` addresses, have configurable durations,
  refuse inbound connections unconditionally, and persist to `banlist.json`.

  Two layers of bans live in one table:
    * **Dynamic bans** (`entries`) — loaded from and persisted atomically to
      `banlist.json` under the Core `"banned_nets"` JSON key (`version: 1`,
      `ban_created`, `banned_until`, `address`). Expired entries are swept on
      load, listing, and write.
    * **Static bans** (`static`) — configured at startup (e.g. CLI `--ban`).
      They never expire, are never written to `banlist.json`, and are not
      removed by `clear/1` or `unban/2`.

  All time arguments are unix seconds passed explicitly (clock-free).
  """

  require Logger

  alias Exnode.P2P.SubNet

  # banman.h DEFAULT_MISBEHAVING_BANTIME: 24 hours
  @default_bantime_s 24 * 3600
  @current_version 1
  @json_key "banned_nets"

  @type entry :: %{
          version: pos_integer(),
          ban_created: integer(),
          banned_until: integer()
        }

  @type t :: %__MODULE__{
          entries: %{SubNet.t() => entry()},
          static: MapSet.t(SubNet.t()),
          default_bantime: pos_integer(),
          dirty: boolean(),
          exact_hosts: %{optional({atom(), binary()}) => integer() | :infinity},
          v4_cidrs: [{SubNet.t(), integer() | :infinity}],
          v6_cidrs: [{SubNet.t(), integer() | :infinity}]
        }

  defstruct entries: %{},
            static: MapSet.new(),
            default_bantime: @default_bantime_s,
            dirty: false,
            exact_hosts: %{},
            v4_cidrs: [],
            v6_cidrs: []

  @doc "Default ban duration in seconds (24 hours, Core `DEFAULT_MISBEHAVING_BANTIME`)."
  def default_bantime, do: @default_bantime_s

  @doc """
  Creates an empty ban list.

  Options:
    * `:default_bantime` — default duration in seconds when `bantime <= 0`
      (default: `86_400`).
    * `:static` — enumerable of `%SubNet{}` structs (or parseable IP/CIDR/Tor v3
      strings) permanently banned for this run (not written to `banlist.json`).
  """
  @spec new(keyword()) :: t()
  def new(opts \\ []) do
    bantime = Keyword.get(opts, :default_bantime, @default_bantime_s)

    static =
      opts
      |> Keyword.get(:static, [])
      |> Enum.map(fn
        %SubNet{} = s ->
          s

        str when is_binary(str) ->
          case SubNet.parse(str) do
            {:ok, s} -> s
            :error -> raise ArgumentError, "invalid static ban target: #{inspect(str)}"
          end
      end)
      |> MapSet.new()

    %__MODULE__{default_bantime: bantime, static: static}
    |> rebuild_index()
  end

  @doc """
  Returns true if `addr` (any form accepted by `SubNet.normalize_addr/1`) is
  banned at unix timestamp `now` by either a static ban or a non-expired
  dynamic ban (single-host or CIDR).
  """
  @spec banned?(t(), term(), integer()) :: boolean()
  def banned?(%__MODULE__{} = bl, addr, now) do
    case SubNet.normalize_addr(addr) do
      nil ->
        false

      {net, _bin} = normalized ->
        exact_banned?(bl.exact_hosts, normalized, now) or
          cidr_banned?(cidrs_for(bl, net), normalized, now)
    end
  end

  @doc """
  Returns true if the exact `%SubNet{}` key is currently banned (either static
  or non-expired dynamic). Matches Core `BanMan::IsBanned(const CSubNet&)`.
  """
  @spec subnet_banned?(t(), SubNet.t(), integer()) :: boolean()
  def subnet_banned?(%__MODULE__{} = bl, %SubNet{} = subnet, now) do
    MapSet.member?(bl.static, subnet) or
      case Map.fetch(bl.entries, subnet) do
        {:ok, %{banned_until: until}} -> now < until
        :error -> false
      end
  end

  @doc """
  Adds or extends a dynamic ban for `subnet` at unix time `now`.

  Options:
    * `:bantime` — duration in seconds (when `absolute: false`; `<= 0` uses
      `bl.default_bantime`), or unix expiration timestamp (when `absolute: true`).
    * `:absolute` — if `true`, `bantime` is an absolute unix timestamp.

  Returns `{:ok, updated_bl}` or `{:error, :past_timestamp}`.
  Matches Core `BanMan::Ban`: if an existing dynamic ban for the exact subnet
  already expires at or after the new `banned_until`, the ban list is left
  unchanged.
  """
  @spec ban(t(), SubNet.t(), integer(), keyword()) ::
          {:ok, t()} | {:error, :past_timestamp}
  def ban(%__MODULE__{} = bl, %SubNet{} = subnet, now, opts \\ []) do
    bantime = Keyword.get(opts, :bantime, 0)
    absolute = Keyword.get(opts, :absolute, false)

    cond do
      absolute and bantime < now ->
        {:error, :past_timestamp}

      true ->
        banned_until =
          cond do
            bantime <= 0 -> now + bl.default_bantime
            absolute -> bantime
            true -> now + bantime
          end

        entry = %{
          version: @current_version,
          ban_created: now,
          banned_until: banned_until
        }

        existing_until =
          case Map.fetch(bl.entries, subnet) do
            {:ok, %{banned_until: u}} -> u
            :error -> nil
          end

        if existing_until != nil and existing_until >= banned_until do
          {:ok, bl}
        else
          bl =
            %{bl | entries: Map.put(bl.entries, subnet, entry), dirty: true}
            |> rebuild_index()

          {:ok, bl}
        end
    end
  end

  @doc """
  Removes an exact `%SubNet{}` from the dynamic ban table.
  Returns `{:ok, updated_bl}` or `:not_found`.
  """
  @spec unban(t(), SubNet.t()) :: {:ok, t()} | :not_found
  def unban(%__MODULE__{} = bl, %SubNet{} = subnet) do
    if Map.has_key?(bl.entries, subnet) do
      bl =
        %{bl | entries: Map.delete(bl.entries, subnet), dirty: true}
        |> rebuild_index()

      {:ok, bl}
    else
      :not_found
    end
  end

  @doc """
  Clears all dynamic bans (preserving startup static bans).
  """
  @spec clear(t()) :: t()
  def clear(%__MODULE__{} = bl) do
    dirty = bl.dirty or map_size(bl.entries) > 0

    %{bl | entries: %{}, dirty: dirty}
    |> rebuild_index()
  end

  @doc """
  Sweeps expired dynamic bans (`now >= banned_until`, matching `banned?/3` so
  expired entries are never returned by `list/2`).
  """
  @spec sweep(t(), integer()) :: t()
  def sweep(%__MODULE__{} = bl, now) do
    kept =
      for {subnet, entry} <- bl.entries, now < entry.banned_until, into: %{} do
        {subnet, entry}
      end

    if map_size(kept) == map_size(bl.entries) do
      bl
    else
      %{bl | entries: kept, dirty: true}
      |> rebuild_index()
    end
  end

  @doc """
  Returns `{swept_bl, list}` where `list` contains active dynamic bans sorted
  by formatted address string.
  """
  @spec list(t(), integer()) :: {t(), [map()]}
  def list(%__MODULE__{} = bl, now) do
    bl = sweep(bl, now)

    rows =
      bl.entries
      |> Enum.map(fn {subnet, %{ban_created: created, banned_until: until}} ->
        %{
          subnet: subnet,
          address: SubNet.format(subnet),
          ban_created: created,
          banned_until: until,
          ban_duration: until - created,
          time_remaining: until - now
        }
      end)
      |> Enum.sort_by(& &1.address)

    {bl, rows}
  end

  @doc "Count of dynamic ban entries."
  @spec size(t()) :: non_neg_integer()
  def size(%__MODULE__{entries: entries}), do: map_size(entries)

  @doc "Count of static ban entries."
  @spec static_size(t()) :: non_neg_integer()
  def static_size(%__MODULE__{static: static}), do: MapSet.size(static)

  @doc "Total active ban count (dynamic + static, deduplicated by subnet)."
  @spec total_size(t()) :: non_neg_integer()
  def total_size(%__MODULE__{entries: entries, static: static}) do
    entries
    |> Map.keys()
    |> MapSet.new()
    |> MapSet.union(static)
    |> MapSet.size()
  end

  # --- Core-compatible banlist.json encoding & persistence -------------------

  @doc """
  Encodes dynamic bans into Core's `banlist.json` format:

      {
        "banned_nets": [
          {
            "version": 1,
            "ban_created": 1700000000,
            "banned_until": 1700086400,
            "address": "192.0.2.0/24"
          }
        ]
      }
  """
  @spec to_json(t()) :: binary()
  def to_json(%__MODULE__{entries: entries}) do
    nets =
      entries
      |> Enum.sort_by(fn {subnet, _} -> SubNet.format(subnet) end)
      |> Enum.map(fn {subnet, %{version: v, ban_created: created, banned_until: until}} ->
        Jason.OrderedObject.new([
          {"version", v},
          {"ban_created", created},
          {"banned_until", until},
          {"address", SubNet.format(subnet)}
        ])
      end)

    Jason.encode!(Jason.OrderedObject.new([{@json_key, nets}]), pretty: true) <> "\n"
  end

  @doc """
  Decodes Core's `banlist.json` text into a `%BanList{}`, sweeping expired
  entries at `now` and dropping entries with unknown versions or unparseable
  addresses (matching Core `BanMapFromJson`).
  """
  @spec from_json(binary(), integer(), keyword()) :: {:ok, t()} | {:error, term()}
  def from_json(json_bin, now, opts \\ []) when is_binary(json_bin) do
    with {:ok, decoded} <- Jason.decode(json_bin),
         {:ok, raw_list} <- extract_banned_nets(decoded) do
      {entries, dropped?} = parse_json_entries(raw_list, now)

      bl =
        new(opts)
        |> Map.put(:entries, entries)
        |> Map.put(:dirty, dropped?)
        |> rebuild_index()

      {:ok, bl}
    end
  end

  @doc """
  Reads `banlist.json` from `path`.

  Returns:
    * `{:ok, bl}` — parsed and swept ban list
    * `:missing` — file does not exist
    * `{:error, reason}` — unreadable or invalid JSON / schema
  """
  @spec read_file(Path.t(), integer(), keyword()) :: {:ok, t()} | :missing | {:error, term()}
  def read_file(path, now, opts \\ []) do
    case File.read(path) do
      {:ok, bin} -> from_json(bin, now, opts)
      {:error, :enoent} -> :missing
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  Atomically writes dynamic bans to `path` (temp file + fsync + rename +
  directory sync, same durability guarantees as `PeerFile.write/3`).
  """
  @spec write_file(t(), Path.t()) :: :ok | {:error, term()}
  def write_file(%__MODULE__{} = bl, path) do
    data = to_json(bl)
    tmp = path <> ".#{:erlang.unique_integer([:positive])}.tmp"
    File.mkdir_p!(Path.dirname(path))

    with :ok <- write_and_sync_tmp(tmp, data),
         :ok <- File.rename(tmp, path),
         :ok <- Exnode.Store.Guard.sync_dir!(Path.dirname(path)) do
      :ok
    else
      err ->
        File.rm(tmp)
        {:error, err}
    end
  end

  defp write_and_sync_tmp(tmp, data) do
    case :file.open(tmp, [:write, :raw, :binary]) do
      {:ok, f} ->
        try do
          with :ok <- :file.write(f, data),
               :ok <- :file.sync(f) do
            :ok
          end
        after
          :file.close(f)
        end

      err ->
        err
    end
  end

  # --- Internal indexing & lookup --------------------------------------------

  defp extract_banned_nets(%{} = map) do
    case Map.fetch(map, @json_key) do
      {:ok, list} when is_list(list) -> {:ok, list}
      :error -> {:ok, []}
      _ -> {:error, :invalid_schema}
    end
  end

  defp extract_banned_nets(_), do: {:error, :invalid_schema}

  defp parse_json_entries(list, now) do
    Enum.reduce(list, {%{}, false}, fn item, {acc, dropped?} ->
      case parse_json_entry(item) do
        {:ok, subnet, %{banned_until: until} = entry} ->
          cond do
            now >= until ->
              {acc, true}

            Map.has_key?(acc, subnet) ->
              existing = Map.fetch!(acc, subnet)
              winner = if until > existing.banned_until, do: entry, else: existing
              {Map.put(acc, subnet, winner), true}

            true ->
              {Map.put(acc, subnet, entry), dropped?}
          end

        {:skip, msg} ->
          Logger.info(msg)
          {acc, true}
      end
    end)
  end

  defp parse_json_entry(%{
         "version" => v,
         "ban_created" => created,
         "banned_until" => until,
         "address" => addr_str
       })
       when is_integer(v) and is_integer(created) and is_integer(until) and is_binary(addr_str) do
    cond do
      v != @current_version ->
        {:skip, "Dropping entry with unknown version (#{v}) from ban list"}

      true ->
        case SubNet.parse(addr_str) do
          {:ok, subnet} ->
            {:ok, subnet, %{version: v, ban_created: created, banned_until: until}}

          :error ->
            {:skip,
             "Dropping entry with unparseable address or subnet (#{addr_str}) from ban list"}
        end
    end
  end

  defp parse_json_entry(other) do
    {:skip, "Dropping malformed entry from ban list: #{inspect(other)}"}
  end

  defp rebuild_index(%__MODULE__{entries: entries, static: static} = bl) do
    # Combine dynamic entries and static bans (static uses :infinity expiry).
    combined =
      Enum.reduce(static, Map.new(entries, fn {s, %{banned_until: u}} -> {s, u} end), fn s, acc ->
        Map.put(acc, s, :infinity)
      end)

    {exact, v4, v6} =
      Enum.reduce(combined, {%{}, [], []}, fn {subnet, until}, {exact, v4, v6} ->
        cond do
          SubNet.single_host?(subnet) ->
            {Map.put(exact, {subnet.net, subnet.addr}, until), v4, v6}

          subnet.net == :ipv4 ->
            {exact, [{subnet, until} | v4], v6}

          subnet.net == :ipv6 ->
            {exact, v4, [{subnet, until} | v6]}
        end
      end)

    %{bl | exact_hosts: exact, v4_cidrs: v4, v6_cidrs: v6}
  end

  defp exact_banned?(exact_hosts, key, now) do
    case Map.fetch(exact_hosts, key) do
      {:ok, :infinity} -> true
      {:ok, until} -> now < until
      :error -> false
    end
  end

  defp cidrs_for(bl, :ipv4), do: bl.v4_cidrs
  defp cidrs_for(bl, :ipv6), do: bl.v6_cidrs
  defp cidrs_for(_bl, _net), do: []

  defp cidr_banned?(cidrs, normalized, now) do
    Enum.any?(cidrs, fn {subnet, until} ->
      (until == :infinity or now < until) and SubNet.match_normalized?(subnet, normalized)
    end)
  end
end
