defmodule Exnode.RPC.Net do
  @moduledoc """
  Core v32.1 `rpc/net.cpp` and `rpc/node.cpp` (`setmocktime`, `uptime`)
  JSON-RPC methods.
  """
  import Bitwise

  alias Exnode.Mempool.Policy
  alias Exnode.P2P.{ASMap, NetAddr, Socks5}
  alias Exnode.RPC.Methods
  import Exnode.RPC.JSON, only: [obj: 1, amount: 1]

  @rpc_misc_error -1
  @rpc_type_error -3
  @rpc_invalid_parameter -8
  @rpc_client_node_already_added -23
  @rpc_client_node_not_connected -29
  @rpc_client_invalid_ip_or_subnet -30
  @rpc_client_p2p_disabled -31
  @rpc_client_node_capacity_reached -34
  @rpc_invalid_params -32602

  @max_mocktime 0xFFFFFFFF

  # Core: setmocktime (rpc/node.cpp). The node's clock (Exnode.Clock) only:
  # timers keep their pace; Exnode.Node.tick/1 runs them now (tests).
  def setmocktime(params, ctx) do
    t = Methods.arg(params, 0)

    cond do
      ctx.params.network != :regtest ->
        {:error, @rpc_misc_error, "setmocktime is for regression testing (-regtest mode) only"}

      not is_integer(t) ->
        {:error, @rpc_type_error,
         "JSON value of type #{Methods.json_type(t)} is not of expected type number"}

      t < 0 or t > @max_mocktime ->
        {:error, @rpc_invalid_parameter,
         "Mocktime must be in the range [0, #{@max_mocktime}], not #{t}."}

      true ->
        Exnode.Clock.set(ctx.clock, t)
        {:ok, nil}
    end
  end

  def uptime(_params, ctx),
    do: {:ok, Methods.now(ctx) - Map.get(ctx, :started_at, Methods.now(ctx))}

  def getconnectioncount(_params, ctx),
    do: {:ok, map_size(Exnode.P2P.Connman.peers(ctx.connman))}

  # Core: getnetworkinfo (field set; values are exnode's)
  def getnetworkinfo(_params, ctx) do
    services = ctx.services
    peers = Exnode.P2P.Connman.peers(ctx.connman)
    inbound = Enum.count(peers, fn {_, p} -> p.type == :inbound end)

    inv =
      if ctx[:tx_relay] do
        try do
          Exnode.P2P.TxRelay.inv_stats(ctx.tx_relay)
        catch
          :exit, _ -> nil
        end
      end

    asmap_version =
      case ctx[:asmap] do
        %ASMap{} = asmap -> [{"asmap_version", ASMap.version_hex(asmap)}]
        _ -> []
      end

    {:ok,
     obj(
       [
         {"version", 320_100},
         {"subversion", ctx.user_agent},
         {"protocolversion", Exnode.P2P.Message.protocol_version()},
         {"localservices",
          services |> Integer.to_string(16) |> String.downcase() |> String.pad_leading(16, "0")},
         {"localservicesnames", service_names(services)},
         {"localrelay", true},
         {"timeoffset", 0},
         {"tx_send_rate", 14},
         {"inv_buckets",
          obj([
            {"inbound", bucket_json(inv && inv[:inbound])},
            {"outbound", bucket_json(inv && inv[:outbound])}
          ])},
         {"networkactive", true},
         {"connections", map_size(peers)},
         {"connections_in", inbound},
         {"connections_out", map_size(peers) - inbound},
         {"networks",
          for(
            {name, net_atom} <- [
              {"ipv4", :ipv4},
              {"ipv6", :ipv6},
              {"onion", :torv3},
              {"i2p", :i2p},
              {"cjdns", :cjdns}
            ],
            do: network_info_json(name, net_atom, ctx)
          )}
       ] ++
         asmap_version ++
         [
           {"relayfee", amount(Policy.default_min_relay_tx_fee())},
           {"incrementalfee", amount(Policy.default_incremental_relay_fee())},
           {"localaddresses", []},
           {"warnings", []}
         ]
     )}
  end

  defp network_info_json(name, net_atom, ctx) do
    reachable_nets = Map.get(ctx, :reachable_nets, [:ipv4, :ipv6])
    proxies = Map.get(ctx, :proxies)

    proxy =
      if net_atom in [:ipv4, :ipv6, :torv3], do: Socks5.proxy_for(proxies, net_atom), else: nil

    reachable = net_atom in reachable_nets

    obj([
      {"name", name},
      {"limited", not reachable},
      {"reachable", reachable},
      {"proxy", Socks5.format_proxy(proxy)},
      {"proxy_randomize_credentials", proxy != nil and Map.get(proxy, :randomize, true)}
    ])
  end

  defp bucket_json(%{backlog: n, count_tok: c, size_tok: s}),
    do: obj([{"backlog", n}, {"count_tok", c}, {"size_tok", s}])

  defp bucket_json(_),
    do: obj([{"backlog", 0}, {"count_tok", 0}, {"size_tok", 0}])

  defp service_names(s) do
    for {name, bit} <- [
          {"NETWORK", 1},
          {"BLOOM", 4},
          {"WITNESS", 8},
          {"COMPACT_FILTERS", 64},
          {"NETWORK_LIMITED", 1024},
          {"P2P_V2", 2048}
        ],
        (s &&& bit) != 0,
        do: name
  end

  # Core: getpeerinfo (Core's field set; values from exnode's peer state)
  def getpeerinfo(_params, ctx) do
    peers = Exnode.P2P.Connman.peers(ctx.connman)

    list =
      peers
      |> Enum.sort_by(fn {_pid, p} -> p[:id] || 0 end)
      |> Enum.with_index()
      |> Enum.map(fn {{pid, p}, idx} ->
        info =
          try do
            Exnode.P2P.Peer.info(pid)
          catch
            :exit, _ -> %{}
          end

        id = p[:id] || idx
        {host, port} = p.target || {"", 0}
        addr_str = format_peer_addr(host, port)
        svc = info[:services] || 0

        mapped_as =
          case {ctx[:asmap], p.target} do
            {%ASMap{} = asmap, target} when target != nil ->
              case NetAddr.mapped_as(NetAddr.from_target(target), asmap) do
                0 -> []
                asn -> [{"mapped_as", asn}]
              end

            _ ->
              []
          end

        ping =
          if(info[:ping_ms], do: [{"pingtime", info.ping_ms / 1000}], else: []) ++
            cond do
              info[:min_ping_us] -> [{"minping", info.min_ping_us / 1_000_000}]
              info[:ping_ms] -> [{"minping", info.ping_ms / 1000}]
              true -> []
            end

        obj(
          [
            {"id", id},
            {"addr", addr_str},
            {"network", peer_network_name("#{host}")}
          ] ++
            mapped_as ++
            [
              {"services",
               svc |> Integer.to_string(16) |> String.downcase() |> String.pad_leading(16, "0")},
              {"servicesnames", service_names(svc)},
              {"relaytxes", p.type != :block_relay and Map.get(info, :relay, true)},
              {"last_inv_sequence", 0},
              {"inv_to_send", 0},
              {"lastsend", info[:last_send] || 0},
              {"lastrecv", info[:last_recv] || 0},
              {"last_transaction", p[:last_tx] || 0},
              {"last_block", p[:last_block] || 0},
              {"bytessent", info[:bytes_sent] || 0},
              {"bytesrecv", info[:bytes_recv] || 0},
              {"conntime", info[:conntime] || 0},
              {"timeoffset", info[:timeoffset] || 0}
            ] ++
            ping ++
            [
              {"version", info[:version] || 0},
              {"subver", info[:user_agent] || ""},
              {"inbound", p.type == :inbound},
              {"bip152_hb_to", Map.get(info, :hb_to, false)},
              {"bip152_hb_from", Map.get(info, :hb_from, false)},
              {"startingheight", info[:start_height] || -1},
              {"presynced_headers", info[:presynced_headers] || -1},
              {"synced_headers", info[:best_known] || -1},
              {"synced_blocks", info[:synced_blocks] || info[:best_known] || -1},
              {"inflight", []},
              {"addr_relay_enabled", Map.get(info, :addr_relay, false)},
              {"addr_processed", info[:addr_processed] || 0},
              {"addr_rate_limited", info[:addr_rate_limited] || 0},
              {"permissions", []},
              {"minfeefilter", amount(info[:feefilter] || 0)},
              {"bytessent_per_msg", obj([])},
              {"bytesrecv_per_msg", obj([])},
              {"connection_type", conn_type(p.type)},
              {"transport_protocol_type", info[:transport_protocol_type] || "v1"},
              # Core: the hex session id for v2, "" otherwise.
              {"session_id",
               if(info[:session_id], do: Base.encode16(info.session_id, case: :lower), else: "")}
            ]
        )
      end)

    {:ok, list}
  end

  # Core: setban (rpc/net.cpp)
  def setban(params, ctx) do
    subnet = Methods.arg(params, 0)
    command = Methods.arg(params, 1)
    bantime = Methods.arg(params, 2, 0)
    absolute = Methods.arg(params, 3, false)

    with {:ok, banman} <- require_banman(ctx),
         :ok <- Methods.check_type(subnet, "string", &is_binary/1),
         :ok <- Methods.check_type(command, "string", &is_binary/1),
         :ok <- check_ban_command(command) do
      case command do
        "add" ->
          with :ok <- Methods.check_type(bantime, "number", &is_integer/1),
               :ok <- Methods.check_type(absolute, "bool", &is_boolean/1) do
            case Exnode.P2P.BanMan.ban(banman, subnet, bantime: bantime, absolute: absolute) do
              {:ok, parsed_subnet} ->
                if ctx[:connman] do
                  try do
                    Exnode.P2P.Connman.disconnect_subnet(ctx.connman, parsed_subnet)
                  catch
                    :exit, _ -> :ok
                  end
                end

                {:ok, nil}

              {:error, :invalid_subnet} ->
                {:error, @rpc_client_invalid_ip_or_subnet, "Error: Invalid IP/Subnet"}

              {:error, :already_banned} ->
                {:error, @rpc_client_node_already_added, "Error: IP/Subnet already banned"}

              {:error, :past_timestamp} ->
                {:error, @rpc_invalid_parameter, "Error: Absolute timestamp is in the past"}
            end
          end

        "remove" ->
          case Exnode.P2P.BanMan.unban(banman, subnet) do
            :ok ->
              {:ok, nil}

            {:error, :invalid_subnet} ->
              {:error, @rpc_client_invalid_ip_or_subnet, "Error: Invalid IP/Subnet"}

            {:error, :not_found} ->
              {:error, @rpc_client_invalid_ip_or_subnet,
               "Error: Unban failed. Requested address/subnet was not previously manually banned."}
          end
      end
    end
  end

  # Core: listbanned (rpc/net.cpp)
  def listbanned(_params, ctx) do
    with {:ok, banman} <- require_banman(ctx) do
      rows =
        banman
        |> Exnode.P2P.BanMan.list_banned()
        |> Enum.map(fn entry ->
          obj([
            {"address", entry.address},
            {"ban_created", entry.ban_created},
            {"banned_until", entry.banned_until},
            {"ban_duration", entry.ban_duration},
            {"time_remaining", entry.time_remaining}
          ])
        end)

      {:ok, rows}
    end
  end

  # Core: clearbanned (rpc/net.cpp)
  def clearbanned(_params, ctx) do
    with {:ok, banman} <- require_banman(ctx) do
      :ok = Exnode.P2P.BanMan.clear_banned(banman)
      {:ok, nil}
    end
  end

  # Core: disconnectnode (rpc/net.cpp)
  def disconnectnode(params, ctx) do
    address = Methods.arg(params, 0)
    nodeid = Methods.arg(params, 1)

    with {:ok, connman} <- require_connman(ctx),
         :ok <- check_optional_type(address, "string", &is_binary/1),
         :ok <- check_optional_type(nodeid, "number", &is_integer/1) do
      selector =
        cond do
          is_binary(address) and address != "" and nodeid == nil ->
            {:ok, {:address, address}}

          is_integer(nodeid) and (address == nil or address == "") ->
            {:ok, {:id, nodeid}}

          true ->
            {:error, @rpc_invalid_params, "Only one of address and nodeid should be provided."}
        end

      with {:ok, sel} <- selector do
        case Exnode.P2P.Connman.disconnect_node(connman, sel) do
          :ok ->
            {:ok, nil}

          {:error, :not_found} ->
            {:error, @rpc_client_node_not_connected, "Node not found in connected nodes"}
        end
      end
    end
  end

  defp require_banman(%{banman: bm}) when bm != nil, do: {:ok, bm}

  defp require_banman(_),
    do:
      {:error, @rpc_client_p2p_disabled, "Error: Peer-to-peer functionality missing or disabled"}

  @connection_types %{
    "outbound-full-relay" => :outbound_full_relay,
    "block-relay-only" => :block_relay,
    "addr-fetch" => :addr_fetch,
    "feeler" => :feeler
  }

  # Core: addconnection (rpc/net.cpp), regtest only. Opens an outbound
  # connection of a given type to an address outside address-book selection
  # (Connman.add_connection/4), as functional tests and fuzzers do.
  def addconnection(params, ctx) do
    address = Methods.arg(params, 0)
    type_in = Methods.arg(params, 1)
    v2 = Methods.arg(params, 2)

    with :ok <- require_regtest(ctx, "addconnection"),
         :ok <- Methods.check_type(address, "string", &is_binary/1),
         :ok <- Methods.check_type(type_in, "string", &is_binary/1),
         :ok <- Methods.check_type(v2, "bool", &is_boolean/1),
         {:ok, type} <- connection_type(type_in),
         :ok <- check_v2_allowed(v2, ctx),
         {:ok, connman} <- require_connman(ctx),
         {:ok, target} <- parse_connection_address(address, ctx) do
      case Exnode.P2P.Connman.add_connection(connman, target, type, v2) do
        :ok ->
          {:ok, obj([{"address", address}, {"connection_type", type_in}])}

        {:error, :capacity} ->
          {:error, @rpc_client_node_capacity_reached,
           "Error: Already at capacity for specified connection type."}
      end
    end
  end

  defp require_regtest(%{params: %{network: :regtest}}, _method), do: :ok

  defp require_regtest(_ctx, method),
    do: {:error, @rpc_misc_error, "#{method} is for regression testing (-regtest mode) only."}

  defp connection_type(type_in) do
    case Map.fetch(@connection_types, type_in) do
      # exnode makes no addr-fetch connections (Core -seednode) yet.
      {:ok, :addr_fetch} ->
        {:error, @rpc_invalid_parameter, "Error: addr-fetch connections are not supported"}

      {:ok, type} ->
        {:ok, type}

      :error ->
        {:error, @rpc_invalid_parameter,
         "Error: Invalid connection_type #{inspect(type_in)}; expected one of " <>
           Enum.join(Map.keys(@connection_types) |> Enum.sort(), ", ")}
    end
  end

  defp check_v2_allowed(true, ctx) do
    if (Map.get(ctx, :services, 0) &&& Exnode.P2P.Message.service(:p2p_v2)) != 0,
      do: :ok,
      else:
        {:error, @rpc_invalid_parameter,
         "Error: Adding v2transport connections requires -v2transport init flag to be set."}
  end

  defp check_v2_allowed(false, _ctx), do: :ok

  defp parse_connection_address(address, ctx) do
    case NetAddr.parse_target(address, ctx.params.default_port) do
      {:ok, target} -> {:ok, target}
      :error -> {:error, @rpc_invalid_parameter, "Error: Invalid address #{inspect(address)}"}
    end
  end

  defp require_connman(%{connman: cm}) when cm != nil, do: {:ok, cm}

  defp require_connman(_),
    do:
      {:error, @rpc_client_p2p_disabled, "Error: Peer-to-peer functionality missing or disabled"}

  defp check_ban_command(cmd) when cmd in ["add", "remove"], do: :ok

  defp check_ban_command(cmd),
    do:
      {:error, @rpc_invalid_parameter,
       "Error: Invalid command #{inspect(cmd)}; expected 'add' or 'remove'"}

  defp check_optional_type(nil, _expected, _ok?), do: :ok
  defp check_optional_type(v, expected, ok?), do: Methods.check_type(v, expected, ok?)

  defp format_peer_addr(host, port) do
    host_str = to_string(host)
    if String.contains?(host_str, ":"), do: "[#{host_str}]:#{port}", else: "#{host_str}:#{port}"
  end

  defp peer_network_name(host) do
    cond do
      NetAddr.onion_host?(host) -> "onion"
      String.contains?(host, ":") -> "ipv6"
      true -> "ipv4"
    end
  end

  defp conn_type(:inbound), do: "inbound"
  defp conn_type(:block_relay), do: "block-relay-only"
  defp conn_type(:manual), do: "manual"
  defp conn_type(_), do: "outbound-full-relay"
end
