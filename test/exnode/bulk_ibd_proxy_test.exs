defmodule Exnode.BulkIBD.ProxyTest do
  use ExUnit.Case, async: true

  @moduletag :tmp_dir
  @onion "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"

  test "bulk CLI sends peer connections through --proxy", %{tmp_dir: dir} do
    {proxy, proxy_port} = listen()
    {direct, direct_port} = listen()

    with_cli(dir, direct_port, ["--proxy", "127.0.0.1:#{proxy_port}"], fn _pid ->
      assert {:ok, sock} = :gen_tcp.accept(proxy, 10_000)
      assert {:socks, 4, "127.0.0.1", ^direct_port} = read_first(sock)
      :gen_tcp.close(sock)
      assert {:error, :timeout} = :gen_tcp.accept(direct, 200)
    end)
  end

  test "bulk CLI uses --onion for onion peers with --no-proxyrandomize", %{tmp_dir: dir} do
    {proxy, proxy_port} = listen()
    {onion, onion_port} = listen()

    with_cli(
      dir,
      "#{@onion}:18444",
      [
        "--proxy",
        "127.0.0.1:#{proxy_port}",
        "--onion",
        "127.0.0.1:#{onion_port}",
        "--onlynet",
        "onion",
        "--no-proxyrandomize"
      ],
      fn pid ->
        assert {:ok, sock} = :gen_tcp.accept(onion, 10_000)
        assert {:socks, 3, @onion, 18444} = read_first(sock)
        :gen_tcp.close(sock)
        assert {:error, :timeout} = :gen_tcp.accept(proxy, 200)
        assert cli_connman(pid).reachable_nets == [:torv3]
      end
    )
  end

  test "bulk CLI applies --onlynet without a proxy", %{tmp_dir: dir} do
    args = ["--onlynet", "ipv6"]

    with_cli(dir, nil, args, fn pid ->
      st = cli_connman(pid)
      assert st.onlynet == [:ipv6]
      assert st.reachable_nets == [:ipv6]
      assert st.proxies == %{default: nil, onion: nil}
    end)
  end

  test "bulk CLI keeps direct connections when no proxy is configured", %{tmp_dir: dir} do
    {direct, direct_port} = listen()

    with_cli(dir, direct_port, [], fn pid ->
      assert {:ok, sock} = :gen_tcp.accept(direct, 10_000)
      assert {:ok, <<_::binary>> = data} = :gen_tcp.recv(sock, 1, 5_000)
      refute data == <<5>>
      :gen_tcp.close(sock)
      assert cli_connman(pid).reachable_nets == [:ipv4, :ipv6]
    end)
  end

  defp listen do
    {:ok, sock} =
      :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true, ip: {127, 0, 0, 1}])

    {:ok, port} = :inet.port(sock)
    on_exit(fn -> :gen_tcp.close(sock) end)
    {sock, port}
  end

  defp read_first(sock) do
    {:ok, <<first>>} = :gen_tcp.recv(sock, 1, 5_000)
    {:ok, <<count>>} = :gen_tcp.recv(sock, 1, 5_000)

    if first == 5 do
      {:ok, methods} = :gen_tcp.recv(sock, count, 5_000)
      method = if 2 in :binary.bin_to_list(methods), do: 2, else: 0
      :ok = :gen_tcp.send(sock, <<5, method>>)

      if method == 2 do
        {:ok, <<1, ulen>>} = :gen_tcp.recv(sock, 2, 5_000)
        {:ok, _} = :gen_tcp.recv(sock, ulen, 5_000)
        {:ok, <<plen>>} = :gen_tcp.recv(sock, 1, 5_000)
        {:ok, _} = :gen_tcp.recv(sock, plen, 5_000)
        :ok = :gen_tcp.send(sock, <<1, 0>>)
      end

      {:ok, <<5, 1, 0, 3, len>>} = :gen_tcp.recv(sock, 5, 5_000)
      {:ok, host} = :gen_tcp.recv(sock, len, 5_000)
      {:ok, <<port::16>>} = :gen_tcp.recv(sock, 2, 5_000)
      {:socks, 2 + byte_size(methods), host, port}
    else
      {:direct, first}
    end
  end

  # The CLI runs in a separate VM because it loops until the node stops
  # and halts on failure.
  defp with_cli(dir, target, extra, fun) do
    connection =
      case target do
        nil -> ["--noconnect"]
        port when is_integer(port) -> ["--connect", "127.0.0.1:#{port}"]
        address when is_binary(address) -> ["--connect", address]
      end

    args =
      [
        "--chain",
        "regtest",
        "--datadir",
        dir,
        "--sync-mode",
        "milestone",
        "--milestone",
        String.duplicate("11", 32) <> ":2",
        "--bulk-milestone-ibd",
        "--no-v2transport",
        "--norpc"
      ] ++ connection ++ extra

    path = Enum.map(:code.get_path(), &List.to_string/1)

    {:ok, pid, _node} =
      :peer.start_link(%{
        name: :peer.random_name(~c"bulkproxy"),
        connection: :standard_io,
        args: [~c"+fnu", ~c"-pa" | Enum.map(path, &String.to_charlist/1)],
        wait_boot: 15_000
      })

    try do
      :peer.cast(pid, Exnode.CLI, :node, [args])
      wait_for_connman(pid, 200)
      fun.(pid)
    after
      :peer.stop(pid)
    end
  end

  defp wait_for_connman(_pid, 0), do: flunk("bulk CLI did not start its connection manager")

  defp wait_for_connman(pid, attempts) do
    case cli_connman(pid) do
      nil ->
        Process.sleep(50)
        wait_for_connman(pid, attempts - 1)

      _ ->
        :ok
    end
  end

  defp cli_connman(pid) do
    names = :peer.call(pid, Exnode.Node, :names, [Exnode.BulkIBD.Node])

    case :peer.call(pid, Process, :whereis, [names.connman]) do
      nil -> nil
      connman -> :peer.call(pid, :sys, :get_state, [connman])
    end
  end
end
