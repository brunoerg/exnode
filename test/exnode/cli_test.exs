defmodule Exnode.CLITest do
  use ExUnit.Case, async: true

  alias Exnode.Store.KV

  @moduletag :tmp_dir
  @asmap_raw_path Path.expand("../../vendor/bitcoin/src/test/data/asmap.raw", __DIR__)

  defp run_cli(fun_expr) do
    erl = System.find_executable("erl")
    pa = Enum.flat_map(:code.get_path(), &["-pa", List.to_string(&1)])

    eval =
      "#{fun_expr}, init:stop(0)."

    System.cmd(erl, ["-noshell" | pa] ++ ["-eval", eval], stderr_to_stdout: true)
  end

  test "reconsider rejects an unknown --chain and a missing store without creating directories",
       %{
         tmp_dir: dir
       } do
    {out, code} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':reconsider([<<"--chain">>, <<"notachain">>, <<"--datadir">>, <<"#{dir}">>])|
      )

    assert code == 1
    assert out =~ "unknown chain notachain"
    refute File.exists?(Path.join(dir, "notachain"))

    {out2, code2} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':reconsider([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>])|
      )

    assert code2 == 1
    assert out2 =~ "cannot open store"
    refute File.exists?(Path.join([dir, "regtest", "index"]))
  end

  test "reconsider rejects malformed hex arguments and closes the store cleanly", %{tmp_dir: dir} do
    idx_dir = Path.join([dir, "regtest", "index"])
    {:ok, kv} = KV.open(idx_dir)
    KV.close(kv)

    {out, code} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':reconsider([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"not-hex">>])|
      )

    assert code == 1
    assert out =~ "invalid block hash"

    # In-process reconsider closes KV on return so the store can be reopened immediately.
    ExUnit.CaptureIO.capture_io(fn ->
      Exnode.CLI.reconsider(["--chain", "regtest", "--datadir", dir])
    end)

    {:ok, kv2} = KV.open(idx_dir, lock_wait_ms: 0)
    KV.close(kv2)
  end

  test "node rejects malformed --connect while accepting IPv4, bracketed IPv6, and default ports",
       %{tmp_dir: dir} do
    {out, code} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--connect">>, <<"2001:db8::1:8333">>])|
      )

    assert code == 1
    assert out =~ "invalid --connect address"

    # Valid IPv6 bracketed + host-without-port pass --connect parsing and reach the FD budget check.
    {out2, code2} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--connect">>, <<"[::1]:18444">>, <<"--connect">>, <<"127.0.0.1">>, <<"--max-connections">>, <<"999999">>])|
      )

    assert code2 == 1
    assert out2 =~ "not enough file descriptors"
  end

  test "node validates --proxy, --onion, and --onlynet flags", %{tmp_dir: dir} do
    {out1, code1} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--onlynet">>, <<"onion">>])|
      )

    assert code1 == 1
    assert out1 =~ "leaves no reachable networks"

    {out2, code2} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--onion">>, <<"127.0.0.1:99999">>])|
      )

    assert code2 == 1
    assert out2 =~ "invalid --onion address"

    {out3, code3} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--onlynet">>, <<"bogus">>])|
      )

    assert code3 == 1
    assert out3 =~ "unknown --onlynet"

    # Valid --onion + --onlynet onion passes CLI parsing and reaches FD budget check.
    {out4, code4} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--onion">>, <<"127.0.0.1:9050">>, <<"--onlynet">>, <<"onion">>, <<"--max-connections">>, <<"999999">>])|
      )

    assert code4 == 1
    assert out4 =~ "not enough file descriptors"

    # Rejects .onion proxy host on --proxy and --onion (no local DNS leak).
    {out5, code5} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--onion">>, <<"foo.onion:9050">>])|
      )

    assert code5 == 1
    assert out5 =~ "proxy host cannot be a .onion address"

    {out6, code6} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--proxy">>, <<"foo.onion:9050">>])|
      )

    assert code6 == 1
    assert out6 =~ "proxy host cannot be a .onion address"

    # Rejects unproxied clearnet DNS --connect under --onlynet onion when only --onion is set.
    {out7, code7} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--onion">>, <<"127.0.0.1:9050">>, <<"--onlynet">>, <<"onion">>, <<"--connect">>, <<"example.com:8333">>])|
      )

    assert code7 == 1
    assert out7 =~ "requires --proxy"

    # Allows DNS --connect under --onlynet onion when a default --proxy is configured.
    {out8, code8} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--proxy">>, <<"127.0.0.1:9050">>, <<"--onlynet">>, <<"onion">>, <<"--connect">>, <<"example.com:8333">>, <<"--max-connections">>, <<"999999">>])|
      )

    assert code8 == 1
    assert out8 =~ "not enough file descriptors"
  end

  test "node validates --ban, --bantime, and --banlist flags", %{tmp_dir: dir} do
    {out1, code1} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--ban">>, <<"not-a-subnet">>])|
      )

    assert code1 == 1
    assert out1 =~ "invalid --ban target"

    {out2, code2} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--bantime">>, <<"0">>])|
      )

    assert code2 == 1
    assert out2 =~ "invalid --bantime"

    {out3, code3} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--banlist">>, <<"">>])|
      )

    assert code3 == 1
    assert out3 =~ "invalid --banlist path"

    # Valid --ban (IP, CIDR, IPv6 CIDR), --bantime, and --banlist pass validation and reach FD check.
    {out4, code4} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--ban">>, <<"192.0.2.1">>, <<"--ban">>, <<"198.51.100.0/24">>, <<"--ban">>, <<"2001:db8::/32">>, <<"--bantime">>, <<"3600">>, <<"--banlist">>, <<"custom_banlist.json">>, <<"--max-connections">>, <<"999999">>])|
      )

    assert code4 == 1
    assert out4 =~ "not enough file descriptors"
  end

  test "node validates --peertimeout", %{tmp_dir: dir} do
    {out1, code1} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--peertimeout">>, <<"0">>])|
      )

    assert code1 == 1
    assert out1 =~ "invalid --peertimeout"

    # A valid --peertimeout passes validation and reaches the FD check.
    {out2, code2} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--peertimeout">>, <<"3600">>, <<"--max-connections">>, <<"999999">>])|
      )

    assert code2 == 1
    assert out2 =~ "not enough file descriptors"
  end

  test "restore reports already-clean stores and rejects unknown chains or missing datadirs", %{
    tmp_dir: dir
  } do
    {out, code} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':restore([<<"--chain">>, <<"notachain">>, <<"--datadir">>, <<"#{dir}">>])|
      )

    assert code == 1
    assert out =~ "unknown chain notachain"

    {out2, code2} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':restore([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>])|
      )

    assert code2 == 1
    assert out2 =~ "store directory does not exist"

    chain_dir = Path.join(dir, "regtest")
    File.mkdir_p!(chain_dir)

    {out3, code3} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':restore([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>])|
      )

    assert code3 == 0
    assert out3 =~ "closed cleanly; nothing to restore"
  end

  test "reconsider on canonical store acquires/releases guard cleanly and keeps exact poisoned_count for unknown/duplicate hashes",
       %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    idx_dir = Path.join(chain_dir, "index")
    {:ok, kv} = KV.open(idx_dir, mode: :canonical)
    h1 = <<1::256>>
    h2 = <<2::256>>
    unknown = <<3::256>>

    :ok =
      KV.write(
        kv,
        [
          {:put, :poisoned, h1, :erlang.term_to_binary(%{height: 1, error: :crash1})},
          {:put, :poisoned, h2, :erlang.term_to_binary(%{height: 2, error: :crash2})},
          {:put, :meta, "poisoned_count", <<2::32>>}
        ],
        sync: true
      )

    KV.close(kv)

    # Clearing an unknown hash + duplicate known hash must leave exact poisoned_count == 1!
    h1_hex = Exnode.Crypto.Hash.to_hex(h1)
    unk_hex = Exnode.Crypto.Hash.to_hex(unknown)

    ExUnit.CaptureIO.capture_io(fn ->
      Exnode.CLI.reconsider(["--chain", "regtest", "--datadir", dir, unk_hex, h1_hex, h1_hex])
    end)

    assert Exnode.Store.Guard.inspect_lock(chain_dir) == :clean
    {:ok, kv2} = KV.open(idx_dir, mode: :canonical)
    assert KV.get(kv2, :meta, "poisoned_count") == {:ok, <<1::32>>}
    assert KV.get(kv2, :poisoned, h1) == :not_found
    assert {:ok, _} = KV.get(kv2, :poisoned, h2)
    KV.close(kv2)

    # Malformed hash argument must fail BEFORE acquiring flush.lock, leaving the canonical store clean.
    {out, code} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':reconsider([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"not-a-valid-hash">>])|
      )

    assert code == 1
    assert out =~ "invalid block hash"
    assert Exnode.Store.Guard.inspect_lock(chain_dir) == :clean
  end

  test "node validates --asmap (absolute, relative to datadir/chain, missing, and corrupt)", %{
    tmp_dir: dir
  } do
    # Missing file (relative resolves under <datadir>/<chain>).
    {out_missing, code_missing} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--asmap">>, <<"missing.dat">>])|
      )

    assert code_missing == 1
    assert out_missing =~ "could not find asmap file"
    assert out_missing =~ Path.join([dir, "regtest", "missing.dat"])

    # Invalid/corrupt ASMap file.
    bad_path = Path.join(dir, "bad.asmap")
    File.write!(bad_path, <<0xFF, 0xFF>>)

    {out_bad, code_bad} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--asmap">>, <<"#{bad_path}">>])|
      )

    assert code_bad == 1
    assert out_bad =~ "could not parse asmap file"

    # Valid absolute path passes ASMap loading and reaches the FD budget check.
    {out_abs, code_abs} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--asmap">>, <<"#{@asmap_raw_path}">>, <<"--max-connections">>, <<"999999">>])|
      )

    assert code_abs == 1
    assert out_abs =~ "not enough file descriptors"

    # Valid relative path placed inside <datadir>/<chain> also loads cleanly.
    chain_dir = Path.join(dir, "regtest")
    File.mkdir_p!(chain_dir)
    File.cp!(@asmap_raw_path, Path.join(chain_dir, "asmap.dat"))

    {out_rel, code_rel} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--asmap">>, <<"asmap.dat">>, <<"--max-connections">>, <<"999999">>])|
      )

    assert code_rel == 1
    assert out_rel =~ "not enough file descriptors"

    # Tilde-prefixed paths expand against HOME, not <datadir>/<chain>.
    {out_tilde, code_tilde} =
      run_cli(
        ~s|'Elixir.Exnode.CLI':node([<<"--chain">>, <<"regtest">>, <<"--datadir">>, <<"#{dir}">>, <<"--asmap">>, <<"~/exnode_nonexistent_asmap.dat">>])|
      )

    assert code_tilde == 1
    assert out_tilde =~ "could not find asmap file"
    assert out_tilde =~ Path.expand("~/exnode_nonexistent_asmap.dat")
    refute out_tilde =~ Path.join([dir, "regtest", "~"])
  end
end
