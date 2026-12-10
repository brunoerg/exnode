defmodule Exnode.P2P.BanMan do
  @moduledoc """
  Single owner of peer discouragement (`Exnode.P2P.Discouraged`,
  `discouraged.dat`) and manual bans (`Exnode.P2P.BanList`, `banlist.json`),
  matching Core's `BanMan`.

  ## Concurrency & fault model

  `BanMan` sits in `p2p_sup` **before** `conns_sup` (`:rest_for_one`), so
  ban and discouragement state survives connection-manager restarts and disk
  fsyncs (`banlist.json`, `discouraged.dat`) never stall `Connman` or `Peer`
  processes.

  Reads (`banned?/2`, `discouraged?/2`, `reject_unwanted/2`) go straight to a
  `:protected`, `read_concurrency: true` ETS table owned by `BanMan` — zero
  GenServer hops and zero mailbox contention even while `BanMan` is flushing
  to disk. To avoid copying large maps onto caller heaps:

    * Discouraged IPs live one row per key: `{{:disc, key}, inserted_at}`.
    * Single-host bans (`/32`, `/128`, `.onion`) live one row per host:
      `{{:ban_host, {net, bin}}, until | :infinity}`.
    * CIDR ranges live in one small row: `{:ban_cidrs, v4_cidrs, v6_cidrs}`.
    * The clock handle lives in `{:meta, clock}`.

  Named `BanMan` processes publish their ETS table under the same registered
  name (`:named_table`), so callers pass the registered name directly without
  an indirection lookup. Unnamed processes (tests using raw PIDs) fall back to
  a `GenServer.call` or can pass the table reference from `table/1`.
  """

  use GenServer
  require Logger

  alias Exnode.Clock
  alias Exnode.P2P.{BanList, Discouraged, PeerFile, SubNet}

  # Periodic tick to prune and flush discouraged.dat (never per insert).
  @tick_ms 1_000
  @disc_flush_s 60

  # --- Supervision & API -----------------------------------------------------

  def start_link(opts) do
    GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))
  end

  @doc "Returns the read-only ETS table owned by this `BanMan` process."
  def table(server), do: GenServer.call(server, :table, 5_000)

  @doc """
  Whether `addr` is currently discouraged (lock-free ETS lookup when `server`
  is a registered name or ETS table ref; falls back to `GenServer.call` for
  raw PIDs).
  """
  def discouraged?(nil, _addr), do: false

  def discouraged?(server, addr) when is_atom(server) or is_reference(server) do
    case ets_meta(server) do
      {:ok, clock} ->
        ets_discouraged?(server, Discouraged.key(addr), Clock.now(clock))

      :error ->
        false
    end
  end

  def discouraged?(server, addr), do: GenServer.call(server, {:discouraged?, addr}, 5_000)

  @doc """
  Whether `addr` is currently manually banned by IP, CIDR, or Tor v3 `.onion`
  (lock-free ETS lookup for registered names / table refs).
  """
  def banned?(nil, _addr), do: false

  def banned?(server, addr) when is_atom(server) or is_reference(server) do
    case ets_meta(server) do
      {:ok, clock} ->
        ets_banned?(server, SubNet.normalize_addr(addr), Clock.now(clock))

      :error ->
        false
    end
  end

  def banned?(server, addr), do: GenServer.call(server, {:banned?, addr}, 5_000)

  @doc """
  Filters out addresses from `addrs` that are either discouraged or manually
  banned right now. Runs lock-free in the caller when `server` is a registered
  name or ETS table ref.
  """
  def reject_unwanted(nil, addrs), do: addrs
  def reject_unwanted(_server, []), do: []

  def reject_unwanted(server, addrs) when is_atom(server) or is_reference(server) do
    case ets_meta(server) do
      {:ok, clock} ->
        now = Clock.now(clock)

        Enum.reject(addrs, fn a ->
          ets_discouraged?(server, Discouraged.key(a), now) or
            ets_banned?(server, SubNet.normalize_addr(a), now)
        end)

      :error ->
        addrs
    end
  end

  def reject_unwanted(server, addrs),
    do: GenServer.call(server, {:reject_unwanted, addrs}, 5_000)

  @doc """
  Records `target` as discouraged (ignoring DNS names and local addresses per
  Core `IsLocal`). Synchronous call so callers/tests observe the update
  immediately in ETS; persistence to `discouraged.dat` stays periodic.
  """
  def discourage(nil, _target), do: :noop
  def discourage(server, target), do: GenServer.call(server, {:discourage, target}, 5_000)

  @doc """
  Adds a manual ban for `subnet_or_str` (`%SubNet{}` or parseable IP/CIDR/Tor
  v3 string) and immediately persists `banlist.json`.

  Returns `{:ok, subnet}` so callers (e.g. RPC) can ask `Connman` to
  disconnect matching connected peers, or `{:error, reason}`.
  """
  def ban(server, subnet_or_str, opts \\ []),
    do: GenServer.call(server, {:ban, subnet_or_str, opts}, 5_000)

  @doc "Removes a manual dynamic ban for `subnet_or_str` and persists `banlist.json`."
  def unban(server, subnet_or_str),
    do: GenServer.call(server, {:unban, subnet_or_str}, 5_000)

  @doc "Clears all dynamic manual bans (preserving startup static bans) and persists `banlist.json`."
  def clear_banned(server), do: GenServer.call(server, :clear_banned, 5_000)

  @doc "Lists active dynamic manual bans (sweeping expired ones first)."
  def list_banned(server), do: GenServer.call(server, :list_banned, 5_000)

  # --- GenServer callbacks ---------------------------------------------------

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)

    clock = Keyword.get(opts, :clock)
    magic = Keyword.get(opts, :magic, <<0, 0, 0, 0>>)
    disc_path = Keyword.get(opts, :discouraged_path)
    banlist_path = Keyword.get(opts, :banlist_path)
    now_wall = Clock.now(clock)
    now_mono = Clock.mono(clock, :second)

    tab =
      case Keyword.get(opts, :name) do
        name when is_atom(name) and name != nil ->
          :ets.new(name, [:named_table, :set, :protected, read_concurrency: true])

        _ ->
          :ets.new(__MODULE__, [:set, :protected, read_concurrency: true])
      end

    disc = read_discouraged(disc_path, magic, now_wall, Keyword.take(opts, [:discouraged_cap]))

    banlist =
      read_banlist(
        banlist_path,
        now_wall,
        Keyword.take(opts, [:bantime, :static_bans])
      )

    :ets.insert(tab, {:meta, clock})
    sync_disc_ets(tab, %{}, disc.entries)
    sync_banlist_ets(tab, %{}, banlist)

    st = %{
      tab: tab,
      clock: clock,
      magic: magic,
      discouraged: disc,
      disc_path: disc_path,
      disc_flushed_at: now_mono,
      banlist: banlist,
      banlist_path: banlist_path
    }

    Process.send_after(self(), :tick, @tick_ms)
    {:ok, st}
  end

  @impl true
  def handle_call(:table, _from, st), do: {:reply, st.tab, st}

  def handle_call({:discouraged?, addr}, _from, st) do
    {:reply, Discouraged.member?(st.discouraged, Discouraged.key(addr), Clock.now(st.clock)), st}
  end

  def handle_call({:banned?, addr}, _from, st) do
    {:reply, BanList.banned?(st.banlist, addr, Clock.now(st.clock)), st}
  end

  def handle_call({:reject_unwanted, addrs}, _from, st) do
    now = Clock.now(st.clock)

    kept =
      Enum.reject(addrs, fn a ->
        Discouraged.member?(st.discouraged, Discouraged.key(a), now) or
          BanList.banned?(st.banlist, a, now)
      end)

    {:reply, kept, st}
  end

  def handle_call({:discourage, target}, _from, st) do
    case Discouraged.key(target) do
      nil ->
        {:reply, :noop, st}

      key ->
        if Discouraged.local?(key) do
          {:reply, :local, st}
        else
          now = Clock.now(st.clock)
          prev_entries = st.discouraged.entries
          next = Discouraged.put(st.discouraged, key, now)

          if map_size(prev_entries) >= st.discouraged.cap do
            # Prune or cap eviction may have removed keys even if size is unchanged.
            sync_disc_ets(st.tab, prev_entries, next.entries)
          else
            :ets.insert(st.tab, {{:disc, key}, now})
          end

          {:reply, :ok, %{st | discouraged: next}}
        end
    end
  end

  def handle_call({:ban, target, opts}, _from, st) do
    now = Clock.now(st.clock)

    with {:ok, subnet, is_subnet?} <- parse_ban_target(target),
         false <- already_banned?(st.banlist, subnet, is_subnet?, now),
         {:ok, bl} <- BanList.ban(st.banlist, subnet, now, opts) do
      prev_exact = st.banlist.exact_hosts

      st =
        %{st | banlist: bl}
        |> write_banlist()

      sync_banlist_ets(st.tab, prev_exact, st.banlist)
      {:reply, {:ok, subnet}, st}
    else
      true -> {:reply, {:error, :already_banned}, st}
      {:error, reason} -> {:reply, {:error, reason}, st}
    end
  end

  def handle_call({:unban, target}, _from, st) do
    with {:ok, subnet, _is_subnet?} <- parse_ban_target(target),
         {:ok, bl} <- BanList.unban(st.banlist, subnet) do
      prev_exact = st.banlist.exact_hosts
      st = write_banlist(%{st | banlist: bl})
      sync_banlist_ets(st.tab, prev_exact, st.banlist)
      {:reply, :ok, st}
    else
      :not_found -> {:reply, {:error, :not_found}, st}
      {:error, reason} -> {:reply, {:error, reason}, st}
    end
  end

  def handle_call(:clear_banned, _from, st) do
    prev_exact = st.banlist.exact_hosts
    st = write_banlist(%{st | banlist: BanList.clear(st.banlist)})
    sync_banlist_ets(st.tab, prev_exact, st.banlist)
    {:reply, :ok, st}
  end

  def handle_call(:list_banned, _from, st) do
    prev_exact = st.banlist.exact_hosts
    {bl, rows} = BanList.list(st.banlist, Clock.now(st.clock))

    st =
      if bl.dirty do
        st = write_banlist(%{st | banlist: bl})
        sync_banlist_ets(st.tab, prev_exact, st.banlist)
        st
      else
        %{st | banlist: bl}
      end

    {:reply, rows, st}
  end

  @impl true
  def handle_info(:tick, st) do
    Process.send_after(self(), :tick, @tick_ms)
    {:noreply, maybe_flush_discouraged(st)}
  end

  def handle_info({Clock, :tick, from, ref}, st) do
    st = maybe_flush_discouraged(st)
    Clock.ticked({from, ref})
    {:noreply, st}
  end

  def handle_info(_msg, st), do: {:noreply, st}

  @impl true
  def terminate(_reason, st) do
    write_discouraged(st)
    write_banlist(st)
    :ok
  end

  # --- Lock-free ETS read helpers --------------------------------------------

  defp ets_meta(tab) do
    case :ets.lookup(tab, :meta) do
      [{:meta, clock}] -> {:ok, clock}
      _ -> :error
    end
  rescue
    ArgumentError -> :error
  end

  defp ets_discouraged?(_tab, nil, _now), do: false

  defp ets_discouraged?(tab, key, now) do
    case :ets.lookup(tab, {:disc, key}) do
      [{_, at}] -> now - at < Discouraged.ttl()
      [] -> false
    end
  rescue
    ArgumentError -> false
  end

  defp ets_banned?(_tab, nil, _now), do: false

  defp ets_banned?(tab, {net, _bin} = normalized, now) do
    ets_exact_banned?(tab, normalized, now) or ets_cidr_banned?(tab, net, normalized, now)
  rescue
    ArgumentError -> false
  end

  defp ets_exact_banned?(tab, key, now) do
    case :ets.lookup(tab, {:ban_host, key}) do
      [{_, :infinity}] -> true
      [{_, until}] -> now < until
      [] -> false
    end
  end

  defp ets_cidr_banned?(tab, net, normalized, now) when net in [:ipv4, :ipv6] do
    case :ets.lookup(tab, :ban_cidrs) do
      [{:ban_cidrs, v4, v6}] ->
        cidrs = if net == :ipv4, do: v4, else: v6

        Enum.any?(cidrs, fn {subnet, until} ->
          (until == :infinity or now < until) and SubNet.match_normalized?(subnet, normalized)
        end)

      [] ->
        false
    end
  end

  defp ets_cidr_banned?(_tab, _net, _normalized, _now), do: false

  # --- ETS synchronization (writer-only, diff-based) -------------------------
  #
  # Insert/update active keys *before* deleting removed keys so concurrent
  # lock-free readers never see an unchanged ban or discouragement vanish
  # during an unrelated mutation.

  defp sync_disc_ets(tab, prev_entries, next_entries) do
    upserts =
      for {k, at} <- next_entries, Map.get(prev_entries, k) != at do
        {{:disc, k}, at}
      end

    if upserts != [], do: :ets.insert(tab, upserts)

    for k <- Map.keys(prev_entries), not Map.has_key?(next_entries, k) do
      :ets.delete(tab, {:disc, k})
    end

    :ok
  end

  defp sync_banlist_ets(tab, prev_exact, %BanList{
         exact_hosts: exact,
         v4_cidrs: v4,
         v6_cidrs: v6
       }) do
    upserts =
      for {k, until} <- exact, Map.get(prev_exact, k) != until do
        {{:ban_host, k}, until}
      end

    if upserts != [], do: :ets.insert(tab, upserts)
    :ets.insert(tab, {:ban_cidrs, v4, v6})

    for k <- Map.keys(prev_exact), not Map.has_key?(exact, k) do
      :ets.delete(tab, {:ban_host, k})
    end

    :ok
  end

  # --- discouraged.dat persistence -------------------------------------------

  defp read_discouraged(nil, _magic, _now, opts), do: Discouraged.new(cap_opt(opts))

  defp read_discouraged(path, magic, now, opts) do
    case PeerFile.read(path, magic) do
      {:ok, term} ->
        t = Discouraged.from_term(term, now, cap_opt(opts))

        if Discouraged.size(t) > 0,
          do: Logger.info("#{Discouraged.size(t)} discouraged addresses loaded")

        t

      :missing ->
        Discouraged.new(cap_opt(opts))

      other ->
        Logger.warning("#{path}: #{inspect(other)}; starting with no discouraged addresses")
        Discouraged.new(cap_opt(opts))
    end
  end

  defp cap_opt(opts), do: if(c = opts[:discouraged_cap], do: [cap: c], else: [])

  defp maybe_flush_discouraged(st) do
    now_mono = Clock.mono(st.clock, :second)

    if now_mono - st.disc_flushed_at >= @disc_flush_s do
      prev_entries = st.discouraged.entries
      d = Discouraged.prune(st.discouraged, Clock.now(st.clock))

      if map_size(d.entries) != map_size(prev_entries),
        do: sync_disc_ets(st.tab, prev_entries, d.entries)

      write_discouraged(%{st | discouraged: d, disc_flushed_at: now_mono})
    else
      st
    end
  end

  defp write_discouraged(%{disc_path: path, discouraged: %{dirty: true} = d} = st)
       when is_binary(path) do
    case PeerFile.write(path, st.magic, Discouraged.to_term(d)) do
      :ok ->
        %{st | discouraged: %{d | dirty: false}}

      err ->
        Logger.warning("could not write #{path}: #{inspect(err)}")
        st
    end
  end

  defp write_discouraged(st), do: st

  # --- banlist.json persistence ----------------------------------------------

  defp parse_ban_target(%SubNet{} = s), do: {:ok, s, not SubNet.single_host?(s)}

  defp parse_ban_target(str) when is_binary(str) do
    case SubNet.parse(str) do
      {:ok, subnet} -> {:ok, subnet, String.contains?(str, "/")}
      :error -> {:error, :invalid_subnet}
    end
  end

  defp parse_ban_target(_), do: {:error, :invalid_subnet}

  defp already_banned?(bl, subnet, true, now), do: BanList.subnet_banned?(bl, subnet, now)

  defp already_banned?(bl, subnet, false, now),
    do: BanList.banned?(bl, {subnet.net, subnet.addr}, now)

  defp banlist_opts(opts) do
    []
    |> then(fn acc ->
      case opts[:bantime] do
        n when is_integer(n) and n > 0 -> [{:default_bantime, n} | acc]
        _ -> acc
      end
    end)
    |> then(fn acc ->
      case opts[:static_bans] do
        list when is_list(list) and list != [] -> [{:static, list} | acc]
        _ -> acc
      end
    end)
  end

  defp read_banlist(nil, _now, opts), do: BanList.new(banlist_opts(opts))

  defp read_banlist(path, now, opts) do
    bl_opts = banlist_opts(opts)

    case BanList.read_file(path, now, bl_opts) do
      {:ok, bl} ->
        if BanList.size(bl) > 0,
          do: Logger.info("#{BanList.size(bl)} banned addresses/subnets loaded from #{path}")

        if bl.dirty, do: flush_banlist_file(bl, path), else: bl

      :missing ->
        BanList.new(bl_opts)

      {:error, reason} ->
        Logger.warning("#{path}: #{inspect(reason)}; starting with no persisted bans")
        BanList.new(bl_opts)
    end
  end

  defp write_banlist(%{banlist_path: path, banlist: bl} = st) when is_binary(path) do
    bl = BanList.sweep(bl, Clock.now(st.clock))

    if bl.dirty do
      %{st | banlist: flush_banlist_file(bl, path)}
    else
      %{st | banlist: bl}
    end
  end

  defp write_banlist(st), do: st

  defp flush_banlist_file(bl, path) do
    case BanList.write_file(bl, path) do
      :ok ->
        %{bl | dirty: false}

      err ->
        Logger.warning("could not write #{path}: #{inspect(err)}")
        bl
    end
  end
end
