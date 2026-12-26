defmodule Exnode.Functional.IdleTest do
  @moduledoc "`Exnode.Lab.Idle`: each kind of unfinished work is seen, and named on a timeout."
  use ExUnit.Case

  alias Exnode.Lab.Idle

  setup do
    {:ok, root: start_supervised!({Task.Supervisor, []})}
  end

  # A process under `root` running `fun`, which reports to the test when it starts.
  defp child(root, fun) do
    test = self()

    {:ok, pid} =
      Task.Supervisor.start_child(root, fn ->
        send(test, {:up, self()})
        fun.()
      end)

    assert_receive {:up, ^pid}, 30_000
    pid
  end

  # Never idle, and for the reason `text`: on a loaded machine the first
  # reports can name something else that runs for a moment.
  defp assert_busy(root, text) do
    Exnode.Test.Wait.wait_until(
      fn ->
        assert {:error, busy} = Idle.await(root, 50)
        Enum.join(busy) =~ text
      end,
      30_000
    )
  end

  defp wait_for(msg), do: receive(do: (^msg -> :ok))

  test "waiting processes are idle", %{root: root} do
    pid = child(root, fn -> wait_for(:stop) end)
    assert pid in Idle.members(root)
    assert Idle.await(root, 30_000) == :ok
  end

  test "a process that computes, also a grandchild, is not", %{root: root} do
    child(root, fn ->
      spawn_link(fn -> Stream.repeatedly(fn -> :ok end) |> Stream.run() end)
      wait_for(:stop)
    end)

    assert_busy(root, "0 messages")
  end

  test "a process in a native call is not", %{root: root} do
    child(root, fn -> :crypto.pbkdf2_hmac(:sha512, "a", "b", 5_000_000, 64) end)
    assert_busy(root, "pbkdf2")
    assert Idle.await(root, 30_000) == :ok
  end

  test "a process waiting for a busy one elsewhere is not", %{root: root} do
    {:ok, server} = Agent.start_link(fn -> nil end)
    spin = fn _ -> Stream.repeatedly(fn -> :ok end) |> Enum.take(5_000_000) |> length() end
    child(root, fn -> Agent.get(server, spin, :infinity) end)
    assert {:error, _} = Idle.await(root, 100)
    assert Idle.await(root, 60_000) == :ok
  end

  # Of an exiting process the VM lists the pid, but gives no information.
  test "the exit of a process is seen by all it is linked to", %{root: root} do
    test = self()

    parent =
      child(root, fn ->
        Process.flag(:trap_exit, true)
        send(test, :trapping)

        for _ <- 1..200 do
          receive do
            {:run, fun} -> spawn_link(fun)
          end

          receive do
            {:EXIT, _, _} -> send(test, :exited)
          end
        end
      end)

    assert_receive :trapping, 30_000

    for _ <- 1..199 do
      send(parent, {:run, fn -> :ok end})
      assert Idle.await(root, 30_000) == :ok
      assert_received :exited
    end
  end

  test "an unread message is not", %{root: root} do
    pid = child(root, fn -> wait_for(:stop) end)
    send(pid, :ignored)
    assert_busy(root, "1 messages")
  end

  # Two processes passing one message to each other: at any instant at least
  # one waits with an empty mailbox, and a single look can find both so.
  test "a message going back and forth is not", %{root: root} do
    bounce = fn ->
      fn ->
        Stream.repeatedly(fn -> receive(do: ({:ball, from} -> send(from, {:ball, self()}))) end)
        |> Stream.run()
      end
    end

    a = child(root, bounce.())
    b = child(root, bounce.())
    send(a, {:ball, b})
    for _ <- 1..20, do: assert({:error, _} = Idle.await(root, 10))
  end

  describe "a connection" do
    setup %{root: root} do
      {:ok, listen} = :gen_tcp.listen(0, [:binary, active: false, ip: {127, 0, 0, 1}])
      {:ok, port} = :inet.port(listen)
      {:ok, client} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false])
      pid = child(root, fn -> wait_for(:stop) end)
      :ok = :gen_tcp.controlling_process(client, pid)
      {:ok, listen: listen, client: client}
    end

    test "is idle once accepted and read to the end, both ways", ctx do
      assert_busy(ctx.root, "connection")

      {:ok, server} = :gen_tcp.accept(ctx.listen)
      assert Idle.await(ctx.root, 30_000) == :ok

      :ok = :gen_tcp.send(server, "hello")
      assert {:error, _} = Idle.await(ctx.root, 200)
      {:ok, "hell"} = :gen_tcp.recv(ctx.client, 4)
      assert {:error, _} = Idle.await(ctx.root, 200)
      {:ok, "o"} = :gen_tcp.recv(ctx.client, 1)
      assert Idle.await(ctx.root, 30_000) == :ok
    end

    test "is not while only one end is closed", ctx do
      {:ok, server} = :gen_tcp.accept(ctx.listen)
      :ok = :gen_tcp.close(server)
      assert {:error, _} = Idle.await(ctx.root, 200)
      :ok = :gen_tcp.close(ctx.client)
      assert Idle.await(ctx.root, 30_000) == :ok
    end
  end
end
