defmodule Exnode.P2P.Socks5 do
  @moduledoc """
  SOCKS5 client (RFC 1928 + RFC 1929 username/password auth) and proxy routing
  configuration, ported from Core v32.1 `netbase.cpp` (`Socks5`,
  `Socks5ErrorString`, `ConnectThroughProxy`, `TorStreamIsolationCredentialsGenerator`).

  Always sends `ATYP = DOMAINNAME` (0x03) so hostname and `.onion` resolution
  happens strictly on the proxy side without leaking DNS queries locally.
  When `randomize_credentials: true` (Core `-proxyrandomize`, default true),
  each connection sends unique random username/password credentials to enable
  Tor SOCKS5 circuit stream isolation.
  """

  alias Exnode.P2P.NetAddr

  # RFC 1928
  @socks_version 0x05
  @method_noauth 0x00
  @method_user_pass 0x02
  @cmd_connect 0x01
  @atyp_ipv4 0x01
  @atyp_domain 0x03
  @atyp_ipv6 0x04
  @reply_succeeded 0x00
  # RFC 1929
  @auth_version 0x01
  # Core netbase.h DEFAULT_SOCKS5_TIMEOUT = 20s (Tor rendezvous takes seconds).
  @default_timeout_ms 20_000

  @type proxy_spec :: %{
          host: String.t(),
          port: 1..65_535,
          randomize: boolean()
        }

  @type proxy_config :: %{
          optional(:default) => proxy_spec() | nil,
          optional(:onion) => proxy_spec() | nil
        }

  @spec default_timeout_ms() :: pos_integer()
  def default_timeout_ms, do: @default_timeout_ms

  @doc """
  Builds a normalized proxy config from node/CLI options:
  * `:proxy` — `{host, port}` default SOCKS5 proxy (all networks including `:torv3`)
  * `:onion` — `{host, port}` SOCKS5 proxy specifically for `:torv3` (overrides `:proxy` for `.onion`)
  * `:proxy_randomize` — whether to send randomized credentials for Tor stream isolation (default `true`)
  """
  @spec config(keyword()) :: proxy_config()
  def config(opts \\ []) do
    randomize = Keyword.get(opts, :proxy_randomize, true)

    %{
      default: normalize_spec(Keyword.get(opts, :proxy), randomize),
      onion: normalize_spec(Keyword.get(opts, :onion), randomize)
    }
  end

  defp normalize_spec(nil, _randomize), do: nil

  defp normalize_spec({host, port}, randomize) when is_integer(port) and port in 1..65_535 do
    host = format_host(host)
    reject_onion_proxy!(host)
    %{host: host, port: port, randomize: randomize}
  end

  defp normalize_spec(%{host: host, port: port} = spec, randomize)
       when is_integer(port) and port in 1..65_535 do
    host = format_host(host)
    reject_onion_proxy!(host)
    %{host: host, port: port, randomize: Map.get(spec, :randomize, randomize)}
  end

  defp reject_onion_proxy!(host) do
    if NetAddr.onion_host?(host) do
      raise ArgumentError, "SOCKS5 proxy host cannot be a .onion address: #{inspect(host)}"
    end
  end

  defp format_host(host) when is_tuple(host), do: host |> :inet.ntoa() |> to_string()
  defp format_host(host), do: to_string(host)

  @doc """
  Selects the configured SOCKS5 proxy for network `net` (`:ipv4 | :ipv6 | :torv3 | :dns`),
  or `nil` for direct connection.
  """
  @spec proxy_for(proxy_config() | nil, atom()) :: proxy_spec() | nil
  def proxy_for(nil, _net), do: nil
  def proxy_for(%{onion: %{host: _, port: _} = onion}, :torv3), do: onion
  def proxy_for(%{default: %{host: _, port: _} = default}, _net), do: default
  def proxy_for(_cfg, _net), do: nil

  @doc """
  Computes the list of reachable P2P networks given `proxy_cfg` and optional
  `onlynet` filter (`nil` or non-empty list of `:ipv4 | :ipv6 | :torv3`).
  """
  @spec reachable_nets(proxy_config() | nil, [atom()] | nil) :: [atom()]
  def reachable_nets(proxy_cfg, onlynet \\ nil) do
    base =
      if proxy_for(proxy_cfg, :torv3) != nil,
        do: [:ipv4, :ipv6, :torv3],
        else: [:ipv4, :ipv6]

    case onlynet do
      nil -> base
      [] -> base
      allowed -> Enum.filter(base, &(&1 in allowed))
    end
  end

  @doc """
  Returns true if dialing a DNS hostname is allowed under `proxy_cfg` and
  `reachable_nets` — either a default proxy is configured (remote resolution
  via `ATYP = DOMAINNAME`) or at least one clearnet network (`:ipv4`/`:ipv6`)
  is reachable.
  """
  @spec dns_allowed?(proxy_config() | nil, [atom()]) :: boolean()
  def dns_allowed?(proxy_cfg, reachable_nets) do
    proxy_for(proxy_cfg, :dns) != nil or Enum.any?(reachable_nets, &(&1 in [:ipv4, :ipv6]))
  end

  @doc "Formats a proxy spec as `host:port` (or `[ipv6]:port`) for RPC output, or `\"\"`."
  @spec format_proxy(proxy_spec() | nil) :: String.t()
  def format_proxy(nil), do: ""

  def format_proxy(%{host: host, port: port}) do
    if String.contains?(host, ":"), do: "[#{host}]:#{port}", else: "#{host}:#{port}"
  end

  # --- Pure wire codecs ------------------------------------------------------

  @doc "Encodes the SOCKS5 greeting (method selection) message."
  @spec encode_greeting({String.t(), String.t()} | nil) :: binary()
  def encode_greeting(nil), do: <<@socks_version, 1, @method_noauth>>
  def encode_greeting({_u, _p}), do: <<@socks_version, 2, @method_noauth, @method_user_pass>>

  @doc "Encodes an RFC 1929 username/password subnegotiation packet."
  @spec encode_auth(String.t(), String.t()) :: {:ok, binary()} | {:error, :auth_too_long}
  def encode_auth(user, pass)
      when is_binary(user) and is_binary(pass) and byte_size(user) <= 255 and
             byte_size(pass) <= 255 do
    {:ok, <<@auth_version, byte_size(user), user::binary, byte_size(pass), pass::binary>>}
  end

  def encode_auth(_user, _pass), do: {:error, :auth_too_long}

  @doc "Encodes a SOCKS5 `CONNECT` request with `ATYP = DOMAINNAME`."
  @spec encode_connect(String.t(), integer()) :: {:ok, binary()} | {:error, :invalid_destination}
  def encode_connect(dest, port)
      when is_binary(dest) and byte_size(dest) > 0 and byte_size(dest) <= 255 and
             is_integer(port) and port in 1..65_535 do
    {:ok,
     <<@socks_version, @cmd_connect, 0, @atyp_domain, byte_size(dest), dest::binary,
       port::big-16>>}
  end

  def encode_connect(_dest, _port), do: {:error, :invalid_destination}

  @doc """
  Generates unique per-connection SOCKS5 credentials for Tor stream isolation
  (Core `-proxyrandomize`).
  """
  @spec random_credentials() :: {String.t(), String.t()}
  def random_credentials do
    cred = :crypto.strong_rand_bytes(16) |> Base.encode16(case: :lower)
    {cred, cred}
  end

  @doc "Maps a SOCKS5 reply code (RFC 1928 + Tor v3 extended codes) to an error atom."
  @spec error_reason(byte()) :: atom() | {:unknown_reply, byte()}
  def error_reason(0x01), do: :general_failure
  def error_reason(0x02), do: :connection_not_allowed
  def error_reason(0x03), do: :network_unreachable
  def error_reason(0x04), do: :host_unreachable
  def error_reason(0x05), do: :connection_refused
  def error_reason(0x06), do: :ttl_expired
  def error_reason(0x07), do: :command_not_supported
  def error_reason(0x08), do: :address_type_not_supported
  # Tor extended onion service errors (Core netbase.cpp Socks5ErrorString)
  def error_reason(0xF0), do: :tor_hs_desc_not_found
  def error_reason(0xF1), do: :tor_hs_desc_invalid
  def error_reason(0xF2), do: :tor_hs_intro_failed
  def error_reason(0xF3), do: :tor_hs_rend_failed
  def error_reason(0xF4), do: :tor_hs_missing_client_auth
  def error_reason(0xF5), do: :tor_hs_wrong_client_auth
  def error_reason(0xF6), do: :tor_hs_bad_address
  def error_reason(0xF7), do: :tor_hs_intro_timeout
  def error_reason(code), do: {:unknown_reply, code}

  # --- Connection & handshake ------------------------------------------------

  @doc """
  Connects to `{dest_host, dest_port}` through the SOCKS5 proxy at
  `{proxy_host, proxy_port}` and returns `{:ok, socket}` (configured with
  `active: :once` and any `:sock_opts`) or `{:error, reason}`.

  Options:
  * `:randomize` — send randomized credentials for Tor stream isolation (default `true`)
  * `:credentials` — explicit `{user, pass}` tuple (overrides `:randomize`)
  * `:timeout_ms` — TCP connect & SOCKS5 handshake timeout (default `20_000`)
  * `:sock_opts` — options applied to the socket once connected (e.g. `send_timeout`)
  """
  @spec connect(
          String.t() | charlist() | :inet.ip_address(),
          1..65_535,
          String.t() | charlist() | :inet.ip_address(),
          1..65_535,
          keyword()
        ) :: {:ok, :gen_tcp.socket()} | {:error, term()}
  def connect(proxy_host, proxy_port, dest_host, dest_port, opts \\ []) do
    timeout_ms = Keyword.get(opts, :timeout_ms, @default_timeout_ms)
    sock_opts = Keyword.get(opts, :sock_opts, [])
    dest = format_host(dest_host)

    auth =
      case Keyword.fetch(opts, :credentials) do
        {:ok, creds} -> creds
        :error -> if Keyword.get(opts, :randomize, true), do: random_credentials(), else: nil
      end

    with {:ok, connect_pkt} <- encode_connect(dest, dest_port),
         {:ok, sock} <- dial_proxy(proxy_host, proxy_port, timeout_ms) do
      finish_connect(sock, connect_pkt, auth, timeout_ms, sock_opts)
    end
  end

  defp finish_connect(sock, connect_pkt, auth, timeout_ms, sock_opts) do
    with {:handshake, :ok} <- {:handshake, handshake(sock, connect_pkt, auth, timeout_ms)},
         :ok <- :inet.setopts(sock, [active: :once, nodelay: true] ++ sock_opts) do
      {:ok, sock}
    else
      {:handshake, {:error, reason}} ->
        :gen_tcp.close(sock)
        {:error, {:socks5, reason}}

      {:error, reason} ->
        :gen_tcp.close(sock)
        {:error, reason}
    end
  end

  defp dial_proxy(host, port, timeout_ms) do
    if NetAddr.onion_host?(host) do
      {:error, :invalid_proxy_host}
    else
      {addr, family} = NetAddr.tcp_host(host)

      :gen_tcp.connect(
        addr,
        port,
        family ++ [:binary, active: false, packet: :raw, nodelay: true],
        timeout_ms
      )
    end
  catch
    :exit, :badarg -> {:error, :einval}
  end

  defp handshake(sock, connect_pkt, auth, timeout_ms) do
    with :ok <- :gen_tcp.send(sock, encode_greeting(auth)),
         {:ok, <<@socks_version, method>>} <- recv_exact(sock, 2, timeout_ms),
         :ok <- maybe_authenticate(sock, method, auth, timeout_ms),
         :ok <- :gen_tcp.send(sock, connect_pkt),
         {:ok, <<@socks_version, rep, rsv, atyp>>} <- recv_exact(sock, 4, timeout_ms),
         :ok <- check_reply(rep, rsv),
         :ok <- drain_bound_addr(sock, atyp, timeout_ms) do
      :ok
    else
      {:ok, _unexpected} -> {:error, :malformed_response}
      {:error, reason} -> {:error, reason}
    end
  end

  defp maybe_authenticate(_sock, @method_noauth, _auth, _timeout_ms), do: :ok

  defp maybe_authenticate(sock, @method_user_pass, {user, pass}, timeout_ms) do
    with {:ok, pkt} <- encode_auth(user, pass),
         :ok <- :gen_tcp.send(sock, pkt),
         {:ok, <<@auth_version, 0>>} <- recv_exact(sock, 2, timeout_ms) do
      :ok
    else
      {:ok, _} -> {:error, :auth_failed}
      {:error, reason} -> {:error, reason}
    end
  end

  defp maybe_authenticate(_sock, method, _auth, _timeout_ms),
    do: {:error, {:unsupported_auth_method, method}}

  defp check_reply(@reply_succeeded, 0), do: :ok
  defp check_reply(@reply_succeeded, _rsv), do: {:error, :malformed_response}
  defp check_reply(rep, _rsv), do: {:error, error_reason(rep)}

  defp drain_bound_addr(sock, @atyp_ipv4, timeout_ms) do
    with {:ok, _} <- recv_exact(sock, 4 + 2, timeout_ms), do: :ok
  end

  defp drain_bound_addr(sock, @atyp_ipv6, timeout_ms) do
    with {:ok, _} <- recv_exact(sock, 16 + 2, timeout_ms), do: :ok
  end

  defp drain_bound_addr(sock, @atyp_domain, timeout_ms) do
    with {:ok, <<len>>} <- recv_exact(sock, 1, timeout_ms),
         {:ok, _} <- recv_exact(sock, len + 2, timeout_ms) do
      :ok
    end
  end

  defp drain_bound_addr(_sock, _atyp, _timeout_ms), do: {:error, :malformed_response}

  defp recv_exact(_sock, 0, _timeout_ms), do: {:ok, <<>>}
  defp recv_exact(sock, len, timeout_ms), do: :gen_tcp.recv(sock, len, timeout_ms)
end
