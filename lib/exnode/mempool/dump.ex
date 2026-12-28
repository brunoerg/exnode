defmodule Exnode.Mempool.Dump do
  @moduledoc """
  The file that keeps the mempool across restarts, `mempool.dat`, in the format
  of Core v32.1 (`node/mempool_persist.cpp`), so that either node reads the
  other's:

      version (8 bytes) · obfuscation key (compact size 8, 8 bytes; version 2)
      count (8) · count × [tx with witness · entry time (8) · fee delta (8)]
      fee deltas of other txs: compact size · [txid · delta (8)]
      unbroadcast txs: compact size · [txid]

  Integers are little-endian. In version 2 all after the key is XORed with it,
  by the position in the file. Version 1 has no key; it is read, not written.

  exnode has no fee deltas (`prioritisetransaction`): it writes 0 and none, and
  passes over those it reads.

  The file is read and written in pieces, never held as a whole.
  """

  alias Exnode.Codec.{CompactSize, Tx}
  alias Exnode.Store.Guard

  @version_no_key 1
  @version 2
  @chunk 1024 * 1024
  @key_size 8

  # --- Writing -----------------------------------------------------------------

  @doc """
  Writes `txs` (`[{%Tx{}, entry time}]`, parents before children) and the txids
  `unbroadcast`. The file is replaced once the new one is on disk: a failure
  leaves the old one. One process at a time writes to `path`. Returns `{:ok,
  bytes}` or `{:error, reason}`.
  """
  # Core: DumpMempool
  def write(path, txs, unbroadcast) do
    :global.trans({{__MODULE__, path}, self()}, fn -> replace(path, txs, unbroadcast) end, [
      node()
    ])
  end

  defp replace(path, txs, unbroadcast) do
    new = path <> ".new"

    with {:ok, fd} <- :file.open(new, [:write, :raw, :binary]) do
      try do
        bytes = write_all(fd, txs, unbroadcast)
        ok!(:file.sync(fd))
        ok!(:file.close(fd))
        ok!(File.rename(new, path))
        Guard.sync_dir!(Path.dirname(path))
        {:ok, bytes}
      rescue
        error -> failed(fd, new, error)
      catch
        {__MODULE__, reason} -> failed(fd, new, reason)
      end
    end
  end

  defp failed(fd, new, reason) do
    :file.close(fd)
    File.rm(new)
    {:error, reason}
  end

  defp write_all(fd, txs, unbroadcast) do
    key = :crypto.strong_rand_bytes(@key_size)
    head = <<@version::little-64, @key_size, key::binary>>
    ok!(:file.write(fd, head))
    out = %{fd: fd, key: key, pos: byte_size(head), buf: [], size: 0}
    out = put(out, <<length(txs)::little-64>>)

    out =
      Enum.reduce(txs, out, fn {tx, time}, out ->
        put(out, [tx.raw || Tx.encode(tx), <<time::little-signed-64, 0::64>>])
      end)

    unbroadcast = Enum.sort(unbroadcast)
    out = put(out, [CompactSize.encode(0), CompactSize.encode(length(unbroadcast)), unbroadcast])
    flush(out).pos
  end

  defp put(out, data) do
    out = %{out | buf: [out.buf | data], size: out.size + IO.iodata_length(data)}
    if out.size >= @chunk, do: flush(out), else: out
  end

  defp flush(out) do
    ok!(:file.write(out.fd, xor(IO.iodata_to_binary(out.buf), out.key, out.pos)))
    %{out | pos: out.pos + out.size, buf: [], size: 0}
  end

  defp ok!(:ok), do: :ok
  defp ok!({:error, reason}), do: throw({__MODULE__, reason})

  # --- Reading -----------------------------------------------------------------

  @doc """
  Reads the file in pieces: `fun.(batch, acc)` gets up to `batch_size` txs at a
  time, `[{%Tx{}, entry time}]` in the order of the file. Returns `{:ok, acc,
  unbroadcast txids}`, `:missing`, or `{:error, reason, acc}` with what came
  before the damage.
  """
  # Core: LoadMempool
  def read(path, batch_size, acc, fun) do
    case :file.open(path, [:read, :raw, :binary]) do
      {:ok, fd} ->
        try do
          read_all(%{fd: fd, key: nil, pos: 0, buf: <<>>}, batch_size, acc, fun)
        after
          :file.close(fd)
        end

      {:error, :enoent} ->
        :missing

      {:error, reason} ->
        {:error, reason, acc}
    end
  end

  defp read_all(input, batch_size, acc, fun) do
    with {:ok, count, input} <- take(input, &header/1),
         {:ok, acc, input} <- read_txs(input, count, batch_size, acc, fun) do
      case take(input, &trailer/1) do
        {:ok, unbroadcast, _} -> {:ok, acc, unbroadcast}
        {:error, reason} -> {:error, reason, acc}
      end
    else
      {:error, reason} -> {:error, reason, acc}
      {:error, reason, acc} -> {:error, reason, acc}
    end
  end

  defp read_txs(input, 0, _batch_size, acc, _fun), do: {:ok, acc, input}

  defp read_txs(input, count, batch_size, acc, fun) do
    {batch, result} = read_batch(input, min(count, batch_size), [])
    acc = if batch == [], do: acc, else: fun.(batch, acc)

    case result do
      {:ok, input} -> read_txs(input, count - length(batch), batch_size, acc, fun)
      {:error, reason} -> {:error, reason, acc}
    end
  end

  defp read_batch(input, 0, batch), do: {Enum.reverse(batch), {:ok, input}}

  defp read_batch(input, n, batch) do
    case take(input, &entry/1) do
      {:ok, entry, input} -> read_batch(input, n - 1, [entry | batch])
      {:error, reason} -> {Enum.reverse(batch), {:error, reason}}
    end
  end

  # What `parse` finds at the front of the input; reads on while that is cut off.
  defp take(input, parse, size \\ @chunk) do
    case parse(parse, input.buf) do
      {{:key, key}, rest} ->
        # From here on the file is obfuscated, what was read of it included.
        input = %{input | key: key}
        take(%{input | buf: xor(rest, key, input.pos - byte_size(rest))}, &count/1)

      {:error, :truncated} ->
        with {:ok, input} <- more(input, size), do: take(input, parse, size * 2)

      {:error, reason} ->
        {:error, reason}

      {value, rest} ->
        {:ok, value, %{input | buf: rest}}
    end
  end

  defp parse(parse, buf) do
    parse.(buf)
  catch
    {:codec_error, reason} -> {:error, reason}
  end

  defp more(input, size) do
    case :file.read(input.fd, size) do
      {:ok, data} ->
        data = if input.key, do: xor(data, input.key, input.pos), else: data
        {:ok, %{input | buf: input.buf <> data, pos: input.pos + byte_size(data)}}

      :eof ->
        {:error, :truncated}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp header(<<@version_no_key::little-64, rest::binary>>), do: count(rest)

  defp header(<<@version::little-64, @key_size, key::binary-size(@key_size), rest::binary>>),
    do: {{:key, key}, rest}

  defp header(<<@version::little-64, size, _::binary>>) when size != @key_size,
    do: {:error, :bad_key}

  defp header(<<version::little-64, _::binary>>) when version != @version,
    do: {:error, :unknown_version}

  defp header(_), do: {:error, :truncated}

  defp count(<<count::little-64, rest::binary>>), do: {count, rest}
  defp count(_), do: {:error, :truncated}

  defp entry(buf) do
    case Tx.decode(buf) do
      {tx, <<time::little-signed-64, _fee_delta::64, rest::binary>>} ->
        # Its fields are parts of the buffer, which one tx would keep whole.
        {:ok, tx} = tx.raw |> :binary.copy() |> Tx.decode_exact()
        {{tx, time}, rest}

      _ ->
        {:error, :truncated}
    end
  end

  defp trailer(buf) do
    {deltas, rest} = CompactSize.decode(buf)
    size = deltas * 40

    with <<_::binary-size(^size), rest::binary>> <- rest,
         {count, rest} = CompactSize.decode(rest),
         size = count * 32,
         <<txids::binary-size(^size), rest::binary>> <- rest do
      {for(<<txid::binary-size(32) <- txids>>, do: :binary.copy(txid)), rest}
    else
      _ -> {:error, :truncated}
    end
  end

  # `data` found at `pos` of the file, with the key applied or removed.
  defp xor(<<>>, _key, _pos), do: <<>>

  defp xor(data, key, pos) do
    shift = rem(pos, @key_size)
    <<head::binary-size(^shift), tail::binary>> = key
    size = byte_size(data)
    pad = :binary.copy(tail <> head, div(size, @key_size) + 1)
    :crypto.exor(data, binary_part(pad, 0, size))
  end
end
