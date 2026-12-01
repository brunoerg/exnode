defmodule Exnode.Test.P2PFuzz do
  @moduledoc """
  Shared P2P decoder fuzzing engine: targets, multi-invariant BEAM oracle,
  seed generators, Bitcoin-aware byte mutators, and delta minimizer.

  Free of `ExUnit` dependencies so it can be used both from `mix test`
  (regression + bounded mutation tests) and from `scripts/fuzz_p2p.exs`
  (OTP 28 JIT line-counter coverage-guided fuzzing).

  Invariants checked on every input:
  1. No uncaught exception or exit (only documented return tuples/atoms).
  2. Atom-table count strictly unchanged (no dynamic atom leaks).
  3. Reduction budget linear in input size (catches amplification/hangs).
  4. Sub-binary retention bounds on components that detach slices from
     receive buffers (`FrameBuffer`, `V2.Transport`, `version.user_agent`,
     `CompactBlock` header & prefilled txs).
  5. Cross-path consistency:
     - `Frame.peek_length/2` agrees with `Frame.decode/2`
     - `FrameBuffer` whole-input == arbitrary chunked input
     - `V2.Transport` whole-input == arbitrary chunked input
     - `Codec.Tx.decode/1` == `Codec.Tx.skip/1` + round-trip encoding
     - `Codec.Block.decode_exact/1` == `Codec.Block.tx_ranges/1` + round-trip
  """
  import Bitwise

  alias Exnode.ChainParams
  alias Exnode.Codec.{Block, CompactSize, Header, Tx}
  alias Exnode.Crypto.{Hash, Secp}
  alias Exnode.P2P.{CompactBlock, Frame, FrameBuffer, Message, NetAddr}
  alias Exnode.P2P.V2.{Cipher, Transport}

  @magic ChainParams.get(:regtest).magic
  @pad_bytes 65_536
  @max_fuzz_input_bytes 131_072

  @targets [
    :v1_frame,
    :v2_wire,
    :v2_plaintext,
    :message,
    :compact_block,
    :codec_tx,
    :codec_block
  ]

  @known_commands ~w(
    version verack ping pong sendheaders sendcmpct wtxidrelay sendaddrv2
    getaddr mempool feefilter getheaders getblocks headers inv getdata
    notfound addr addrv2 getcfilters getcfheaders getcfcheckpt
    block tx cmpctblock getblocktxn blocktxn
  )
  @known_commands_tuple List.to_tuple(@known_commands)

  # Fixed deterministic BIP324 keys (valid 32-byte secp256k1 scalars) so v2
  # targets are deterministic and avoid repeated keygen per fuzz iteration.
  @v2_sk_init <<1::256>>
  @v2_sk_resp <<2::256>>
  @v2_garbage_init <<0xAA, 0xBB, 0xCC, 0xDD>>
  @v2_garbage_resp <<0x11, 0x22>>

  def targets, do: @targets
  def magic, do: @magic
  def max_input_bytes, do: @max_fuzz_input_bytes

  @doc "Modules to instrument with OTP 28 `:line_coverage` for a given target."
  def target_modules(:v1_frame), do: [Frame, FrameBuffer]
  def target_modules(:v2_wire), do: [Transport, Cipher, Frame, FrameBuffer]
  def target_modules(:v2_plaintext), do: [Transport, Cipher, Frame, FrameBuffer]
  def target_modules(:message), do: [Message, NetAddr, CompactSize, Header]
  def target_modules(:compact_block), do: [CompactBlock, CompactSize, Header, Tx, Block]
  def target_modules(:codec_tx), do: [Tx, CompactSize]
  def target_modules(:codec_block), do: [Block, Header, Tx, CompactSize]

  def all_target_modules do
    @targets |> Enum.flat_map(&target_modules/1) |> Enum.uniq()
  end

  @doc "Eagerly loads all target modules and initializes cached v2 keys."
  def warmup do
    for mod <- all_target_modules(), do: Code.ensure_loaded!(mod)
    _ = v2_pub_init()
    _ = v2_pub_resp()
    :ok
  end

  # --- Oracle ----------------------------------------------------------------

  @doc """
  Runs `target` against `input`, checking all invariants.
  Returns `:ok` or `{:fail, reason}`.

  Options:
  - `:reduction_limit` — override default linear reduction ceiling.
  - `:check_atoms` — assert VM-global `:atom_count` did not grow (default `true`;
    pass `false` inside `async: true` ExUnit tests where other processes may load modules).
  """
  def check(target, input, opts \\ []) when target in @targets and is_binary(input) do
    check_atoms? = Keyword.get(opts, :check_atoms, true)
    atoms_before = if check_atoms?, do: :erlang.system_info(:atom_count), else: 0
    {:reductions, reds_before} = Process.info(self(), :reductions)

    result =
      try do
        run_target(target, input)
      rescue
        e -> {:fail, {:exception, e, __STACKTRACE__}}
      catch
        kind, reason -> {:fail, {:throw_or_exit, kind, reason, __STACKTRACE__}}
      end

    {:reductions, reds_after} = Process.info(self(), :reductions)
    atoms_after = if check_atoms?, do: :erlang.system_info(:atom_count), else: 0
    reds = reds_after - reds_before

    # Generous linear ceiling: catches infinite loops and quadratic/amplification
    # bombs while avoiding false positives on legitimate dense structures
    # (e.g. witness stacks of empty items or 1000-entry addrv2 vectors).
    red_limit =
      Keyword.get_lazy(opts, :reduction_limit, fn ->
        max(1_500_000, byte_size(input) * 6_000)
      end)

    cond do
      result != :ok ->
        result

      check_atoms? and atoms_after != atoms_before ->
        {:fail, {:atom_leak, atoms_before, atoms_after}}

      reds > red_limit ->
        {:fail, {:reduction_budget_exceeded, reds, red_limit, byte_size(input)}}

      true ->
        :ok
    end
  end

  # --- Target implementations ------------------------------------------------

  defp run_target(:v1_frame, input) do
    # 1. Direct Frame.decode / Frame.peek_length consistency.
    peek = Frame.peek_length(@magic, input)
    dec = Frame.decode(@magic, input)

    with :ok <- check_v1_peek_consistency(peek, dec) do
      # 2. Streaming equivalence: one-shot vs chunked FrameBuffer.
      sliced = pad_slice(input)
      one_shot = drain_v1(FrameBuffer.append(FrameBuffer.new(), sliced))

      chunks = deterministic_chunks(input)

      chunked =
        chunks
        |> Enum.reduce_while({FrameBuffer.new(), []}, fn chunk, {fb, acc} ->
          fb = FrameBuffer.append(fb, pad_slice(chunk))

          case drain_v1(fb) do
            {:more, fb2, evs} -> {:cont, {fb2, acc ++ evs}}
            {:error, reason, evs} -> {:halt, {:error, reason, acc ++ evs}}
          end
        end)
        |> case do
          {:error, reason, acc} -> {:error, reason, acc}
          {fb, acc} -> {:more, fb, acc}
        end

      with :ok <- compare_v1_streams(one_shot, chunked),
           :ok <- check_v1_retention(one_shot),
           :ok <- check_v1_retention(chunked) do
        :ok
      end
    end
  end

  defp run_target(:v2_wire, <<>>), do: :ok

  defp run_target(:v2_wire, <<mode, wire::binary>>) do
    initiating = (mode &&& 1) == 1
    {t1, _out1} = new_v2_transport(initiating)
    {t2, _out2} = new_v2_transport(initiating)

    res_whole = run_v2_chunks(t1, [pad_slice(wire)])
    res_chunked = run_v2_chunks(t2, Enum.map(deterministic_chunks(wire), &pad_slice/1))

    with :ok <- validate_v2_result(res_whole),
         :ok <- validate_v2_result(res_chunked),
         :ok <- compare_v2_results(res_whole, res_chunked) do
      :ok
    end
  end

  defp run_target(:v2_plaintext, input) do
    packets = split_v2_packets(input)
    {sender, receiver} = established_v2_pair()

    {wire_chunks, expected_outcomes} =
      Enum.reduce(packets, {sender.cipher, [], []}, fn {ignore?, contents}, {c, ws, exps} ->
        {c2, pkt} = Cipher.encrypt(c, contents, <<>>, ignore?)

        exp =
          cond do
            byte_size(contents) > 1 + 12 + 4_000_000 -> :too_large
            ignore? -> :decoy
            true -> :deliver
          end

        {c2, [pkt | ws], [exp | exps]}
      end)
      |> then(fn {_c, ws, exps} -> {Enum.reverse(ws), Enum.reverse(exps)} end)

    wire = IO.iodata_to_binary(wire_chunks)

    res_whole = run_v2_chunks(receiver, [pad_slice(wire)])
    # Re-create fresh receiver state at the exact same cipher position for chunked test.
    {_sender2, receiver2} = established_v2_pair()
    res_chunked = run_v2_chunks(receiver2, Enum.map(deterministic_chunks(wire), &pad_slice/1))

    with :ok <- validate_v2_result(res_whole),
         :ok <- validate_v2_result(res_chunked),
         :ok <- compare_v2_results(res_whole, res_chunked),
         :ok <- validate_v2_plaintext_delivery(res_whole, expected_outcomes) do
      :ok
    end
  end

  defp run_target(:message, <<>>), do: :ok

  defp run_target(:message, <<sel, rest::binary>>) do
    {cmd, payload} = select_command(sel, rest)
    sliced = pad_slice(payload)

    case Message.decode(cmd, sliced) do
      {:ok, decoded} ->
        check_decoded_message(cmd, decoded)

      {:error, _reason} ->
        :ok

      {:unknown, ^cmd} ->
        :ok

      other ->
        {:fail, {:unexpected_message_decode_result, cmd, other}}
    end
  end

  defp run_target(:compact_block, <<>>), do: :ok

  defp run_target(:compact_block, <<sel, rest::binary>>) do
    sliced = pad_slice(rest)

    case rem(sel, 3) do
      0 ->
        case CompactBlock.decode(sliced) do
          {:ok, %CompactBlock{} = cb} ->
            with :ok <- check_detached(cb.header.raw, :compact_block_header),
                 :ok <- check_prefilled_detached(cb.prefilled),
                 :ok <- check_compact_block_init(cb) do
              _ = CompactBlock.encode(cb)
              :ok
            end

          {:error, :malformed} ->
            :ok

          other ->
            {:fail, {:unexpected_cmpctblock_result, other}}
        end

      1 ->
        case CompactBlock.decode_getblocktxn(sliced) do
          {:ok, hash, indexes} ->
            cond do
              byte_size(hash) != 32 ->
                {:fail, {:bad_getblocktxn_hash_size, byte_size(hash)}}

              not strictly_increasing_u16?(indexes, -1) ->
                {:fail, {:bad_getblocktxn_indexes, Enum.take(indexes, 10)}}

              true ->
                re = CompactBlock.encode_getblocktxn(hash, indexes)

                case CompactBlock.decode_getblocktxn(re) do
                  {:ok, ^hash, ^indexes} -> :ok
                  other -> {:fail, {:getblocktxn_roundtrip_mismatch, other}}
                end
            end

          {:error, :malformed} ->
            :ok

          other ->
            {:fail, {:unexpected_getblocktxn_result, other}}
        end

      2 ->
        case CompactBlock.decode_blocktxn(sliced) do
          {:ok, hash, txs} when byte_size(hash) == 32 and is_list(txs) ->
            :ok

          {:error, :malformed} ->
            :ok

          other ->
            {:fail, {:unexpected_blocktxn_result, other}}
        end
    end
  end

  defp run_target(:codec_tx, input) do
    dec_res =
      try do
        {:ok, Tx.decode(input)}
      catch
        {:codec_error, reason} -> {:error, reason}
      end

    skip_res =
      try do
        {:ok, Tx.skip(input)}
      catch
        {:codec_error, reason} -> {:error, reason}
      end

    exact_res = Tx.decode_exact(input)

    with :ok <- check_tx_skip_parity(input, dec_res, skip_res),
         :ok <- check_tx_exact(input, dec_res, exact_res) do
      :ok
    end
  end

  defp run_target(:codec_block, input) do
    exact_res = Block.decode_exact(input)
    ranges_res = Block.tx_ranges(input)

    case {exact_res, ranges_res} do
      {{:ok, %Block{} = b}, {:ok, ranges}} when is_tuple(ranges) ->
        cond do
          tuple_size(ranges) != length(b.txs) ->
            {:fail, {:block_ranges_count_mismatch, tuple_size(ranges), length(b.txs)}}

          IO.iodata_to_binary(Block.encode(b)) != input ->
            {:fail, :block_roundtrip_mismatch}

          true ->
            check_block_tx_ranges(input, b.txs, Tuple.to_list(ranges))
        end

      {{:error, r1}, {:error, r2}} when r1 == r2 ->
        :ok

      {{:error, r1}, {:error, r2}} ->
        {:fail, {:block_error_reason_mismatch, r1, r2}}

      other ->
        {:fail, {:block_ranges_parity_mismatch, other}}
    end
  end

  # --- Target helper checks --------------------------------------------------

  defp check_v1_peek_consistency(:more, :more), do: :ok
  defp check_v1_peek_consistency({:error, r}, {:error, r}), do: :ok

  defp check_v1_peek_consistency({:ok, _len}, :more), do: :ok

  defp check_v1_peek_consistency({:ok, len}, {:ok, _cmd, payload, _rest})
       when byte_size(payload) == len, do: :ok

  defp check_v1_peek_consistency({:ok, _len}, {:reject, _cmd, _rest}), do: :ok

  defp check_v1_peek_consistency(peek, dec),
    do: {:fail, {:v1_peek_decode_mismatch, peek, dec}}

  defp drain_v1(fb), do: do_drain_v1(fb, [])

  defp do_drain_v1(fb, acc) do
    case FrameBuffer.next(fb, @magic) do
      {:ok, cmd, payload, fb2} ->
        do_drain_v1(fb2, [{:ok, cmd, payload} | acc])

      {:reject, cmd, fb2} ->
        do_drain_v1(fb2, [{:reject, cmd} | acc])

      {:more, fb2} ->
        {:more, fb2, Enum.reverse(acc)}

      {:error, reason} ->
        {:error, reason, Enum.reverse(acc)}
    end
  end

  defp compare_v1_streams({:more, fb1, ev1}, {:more, fb2, ev2}) do
    if ev1 == ev2 and fb1.data == fb2.data and FrameBuffer.size(fb1) == FrameBuffer.size(fb2) do
      :ok
    else
      {:fail, {:v1_streaming_mismatch, {ev1, fb1.bytes}, {ev2, fb2.bytes}}}
    end
  end

  defp compare_v1_streams({:error, r1, ev1}, {:error, r2, ev2}) do
    if r1 == r2 and ev1 == ev2 do
      :ok
    else
      {:fail, {:v1_streaming_error_mismatch, {r1, ev1}, {r2, ev2}}}
    end
  end

  defp compare_v1_streams(a, b), do: {:fail, {:v1_streaming_shape_mismatch, a, b}}

  defp check_v1_retention({:more, fb, events}) do
    with :ok <- check_own_rest(fb.data, :v1_remainder) do
      Enum.reduce_while(events, :ok, fn
        {:ok, _cmd, payload}, :ok ->
          case check_v1_payload_detached(payload) do
            :ok -> {:cont, :ok}
            err -> {:halt, err}
          end

        _, :ok ->
          {:cont, :ok}
      end)
    end
  end

  defp check_v1_retention({:error, _reason, events}) do
    Enum.reduce_while(events, :ok, fn
      {:ok, _cmd, payload}, :ok ->
        case check_v1_payload_detached(payload) do
          :ok -> {:cont, :ok}
          err -> {:halt, err}
        end

      _, :ok ->
        {:cont, :ok}
    end)
  end

  defp check_v1_payload_detached(payload) do
    # FrameBuffer copies whenever referenced_byte_size - byte_size >= 4096.
    if :binary.referenced_byte_size(payload) - byte_size(payload) >= 4096 do
      {:fail,
       {:v1_payload_retention_leak, byte_size(payload), :binary.referenced_byte_size(payload)}}
    else
      :ok
    end
  end

  defp check_own_rest(rest, label) do
    # FrameBuffer.own_rest copies whenever referenced_byte_size > 2 * byte_size.
    # Allow BEAM's normal small growable-binary slack (e.g. 256-byte append
    # buffer while a frame is still accumulating) while still catching any
    # retention of the 64 KiB padded receive buffer.
    if byte_size(rest) > 64 and
         :binary.referenced_byte_size(rest) > max(4 * byte_size(rest), 4096) do
      {:fail, {label, :retention_leak, byte_size(rest), :binary.referenced_byte_size(rest)}}
    else
      :ok
    end
  end

  defp check_detached(bin, label) do
    if byte_size(bin) > 64 and :binary.referenced_byte_size(bin) - byte_size(bin) >= 4096 do
      {:fail, {label, :retention_leak, byte_size(bin), :binary.referenced_byte_size(bin)}}
    else
      :ok
    end
  end

  defp new_v2_transport(initiating) do
    if initiating do
      Transport.new(true, @magic,
        key: {@v2_sk_init, v2_pub_init()},
        garbage: @v2_garbage_init
      )
    else
      Transport.new(false, @magic,
        key: {@v2_sk_resp, v2_pub_resp()},
        garbage: @v2_garbage_resp
      )
    end
  end

  defp v2_pub_init do
    case :persistent_term.get({__MODULE__, :v2_pub_init}, nil) do
      nil ->
        {:ok, pub} = Secp.ellswift_create(@v2_sk_init, <<0::256>>)
        :persistent_term.put({__MODULE__, :v2_pub_init}, pub)
        pub

      pub ->
        pub
    end
  end

  defp v2_pub_resp do
    case :persistent_term.get({__MODULE__, :v2_pub_resp}, nil) do
      nil ->
        {:ok, pub} = Secp.ellswift_create(@v2_sk_resp, <<1::256>>)
        :persistent_term.put({__MODULE__, :v2_pub_resp}, pub)
        pub

      pub ->
        pub
    end
  end

  defp established_v2_pair do
    {a, a_out} = new_v2_transport(true)
    {b, <<>>} = new_v2_transport(false)
    {:ok, b, b_out, []} = Transport.received(b, a_out)
    {:ok, a, a_out2, []} = Transport.received(a, b_out)
    {:ok, b, <<>>, []} = Transport.received(b, a_out2)
    {a, b}
  end

  defp run_v2_chunks(t, chunks) do
    Enum.reduce_while(chunks, {:ok, t, [], []}, fn chunk, {:ok, cur, outs, msgs} ->
      case Transport.received(cur, chunk) do
        {:ok, cur2, out, new_msgs} ->
          {:cont, {:ok, cur2, [outs, out], msgs ++ new_msgs}}

        {:v1, bytes} ->
          {:halt, {:v1, bytes, IO.iodata_to_binary(outs), msgs}}

        {:error, reason} ->
          {:halt, {:error, reason, IO.iodata_to_binary(outs), msgs}}

        other ->
          {:halt, {:unexpected, other}}
      end
    end)
    |> case do
      {:ok, cur, outs, msgs} -> {:ok, cur, IO.iodata_to_binary(outs), msgs}
      other -> other
    end
  end

  defp validate_v2_result({:ok, %Transport{} = t, out, msgs})
       when is_binary(out) and is_list(msgs) do
    with :ok <- check_own_rest(t.buf, :v2_buf_remainder) do
      Enum.reduce_while(msgs, :ok, fn
        :reject, :ok ->
          {:cont, :ok}

        {:msg, cmd, payload}, :ok when is_binary(cmd) and is_binary(payload) ->
          if valid_printable_cmd?(cmd) do
            {:cont, :ok}
          else
            {:halt, {:fail, {:v2_invalid_command_emitted, cmd}}}
          end

        other, :ok ->
          {:halt, {:fail, {:v2_unexpected_msg_shape, other}}}
      end)
    end
  end

  defp validate_v2_result({:v1, bytes, out, msgs})
       when is_binary(bytes) and is_binary(out) and is_list(msgs),
       do: :ok

  defp validate_v2_result({:error, _reason, out, msgs})
       when is_binary(out) and is_list(msgs),
       do: :ok

  defp validate_v2_result(other), do: {:fail, {:v2_unexpected_result, other}}

  defp compare_v2_results({:ok, t1, out1, m1}, {:ok, t2, out2, m2}) do
    if t1.recv_state == t2.recv_state and t1.send_state == t2.send_state and
         t1.recv_len == t2.recv_len and out1 == out2 and m1 == m2 and
         t1.buf <> t1.tail == t2.buf <> t2.tail do
      :ok
    else
      {:fail,
       {:v2_streaming_mismatch, {t1.recv_state, byte_size(out1), length(m1)},
        {t2.recv_state, byte_size(out2), length(m2)}}}
    end
  end

  defp compare_v2_results({:v1, b1, out1, m1}, {:v1, b2, out2, m2}) do
    # Note: on {:v1, bytes}, chunked delivery stops as soon as the 16-byte
    # prefix completes, whereas whole delivery passes the full buffer. The
    # 16-byte prefix and remaining stream bytes must agree.
    if out1 == out2 and m1 == m2 and byte_size(b1) >= 16 and byte_size(b2) >= 16 and
         binary_part(b1, 0, 16) == binary_part(b2, 0, 16) do
      :ok
    else
      {:fail, {:v2_v1_fallback_mismatch, {byte_size(b1), out1, m1}, {byte_size(b2), out2, m2}}}
    end
  end

  defp compare_v2_results({:error, r1, _out1, m1}, {:error, r2, _out2, m2}) do
    # On disconnect (`{:error, reason}`), earlier chunks may have already
    # flushed handshake bytes or delivered valid earlier packets before a
    # subsequent packet triggered the error, whereas a single-chunk read
    # discards the whole batch on error. The error reason must match, and
    # `m1` (one-shot) must be a prefix of `m2` (chunked).
    if r1 == r2 and List.starts_with?(m2, m1) do
      :ok
    else
      {:fail, {:v2_streaming_error_mismatch, {r1, m1}, {r2, m2}}}
    end
  end

  defp compare_v2_results(a, b), do: {:fail, {:v2_streaming_shape_mismatch, a, b}}

  defp validate_v2_plaintext_delivery({:ok, _t, <<>>, msgs}, expected) do
    delivered = Enum.count(expected, &(&1 == :deliver))

    if length(msgs) == delivered do
      :ok
    else
      {:fail, {:v2_plaintext_delivery_count_mismatch, delivered, length(msgs)}}
    end
  end

  defp validate_v2_plaintext_delivery({:error, {:packet_too_large, _}, <<>>, _msgs}, expected) do
    if Enum.any?(expected, &(&1 == :too_large)),
      do: :ok,
      else: {:fail, :v2_unexpected_packet_too_large}
  end

  defp validate_v2_plaintext_delivery(other, _expected),
    do: {:fail, {:v2_plaintext_unexpected_outcome, other}}

  defp split_v2_packets(<<>>), do: [{false, <<>>}]

  defp split_v2_packets(bin) do
    do_split_v2_packets(bin, 0, [])
  end

  defp do_split_v2_packets(<<>>, _n, acc), do: Enum.reverse(acc)
  defp do_split_v2_packets(rest, n, acc) when n >= 8, do: Enum.reverse([{false, rest} | acc])

  defp do_split_v2_packets(<<flags, len_byte, rest::binary>>, n, acc) do
    ignore? = (flags &&& 1) == 1
    take = min(len_byte, byte_size(rest))
    <<content::binary-size(^take), tail::binary>> = rest
    do_split_v2_packets(tail, n + 1, [{ignore?, content} | acc])
  end

  defp do_split_v2_packets(<<flags, rest::binary>>, _n, acc) do
    Enum.reverse([{(flags &&& 1) == 1, rest} | acc])
  end

  defp select_command(sel, rest) when sel < tuple_size(@known_commands_tuple) do
    {elem(@known_commands_tuple, sel), rest}
  end

  defp select_command(sel, rest) do
    # Unknown/arbitrary command string (0..12 bytes from rest).
    cmd_len = min(rem(sel, 13), byte_size(rest))
    <<cmd::binary-size(^cmd_len), payload::binary>> = rest
    {cmd, payload}
  end

  defp check_decoded_message("version", {:version, v}) do
    if is_binary(v.user_agent) and byte_size(v.user_agent) <= 256 do
      check_detached(v.user_agent, :version_user_agent)
    else
      {:fail, {:bad_version_user_agent, v.user_agent}}
    end
  end

  defp check_decoded_message(cmd, {tag, addrs})
       when cmd in ["addr", "addrv2"] and tag in [:addr, :addrv2] and is_list(addrs) do
    if length(addrs) > Message.max_addr_to_send() do
      {:fail, {:addr_exceeded_max, length(addrs)}}
    else
      # Exercise NetAddr classification on every decoded address.
      for a <- addrs do
        _ = NetAddr.valid?(a)
        _ = NetAddr.routable?(a)
        _ = NetAddr.group(a)
        _ = NetAddr.service_key(a)
      end

      :ok
    end
  end

  defp check_decoded_message("headers", {:headers, hs}) when is_list(hs) do
    if length(hs) > Message.max_headers_results(),
      do: {:fail, {:headers_exceeded_max, length(hs)}},
      else: :ok
  end

  defp check_decoded_message(cmd, {tag, items})
       when cmd in ["inv", "getdata", "notfound"] and tag in [:inv, :getdata, :notfound] and
              is_list(items) do
    if length(items) > Message.max_inv_sz(),
      do: {:fail, {:inv_exceeded_max, length(items)}},
      else: :ok
  end

  defp check_decoded_message(_cmd, _decoded), do: :ok

  defp check_prefilled_detached(prefilled) do
    Enum.reduce_while(prefilled, :ok, fn {_idx, %Tx{raw: raw}}, :ok ->
      case check_detached(raw, :compact_block_prefilled_tx) do
        :ok -> {:cont, :ok}
        err -> {:halt, err}
      end
    end)
  end

  defp check_compact_block_init(cb) do
    case CompactBlock.init(cb, fn _keys, _ids -> %{} end) do
      :invalid ->
        :ok

      :failed ->
        :ok

      {:ok, partial} ->
        missing = CompactBlock.missing(partial)

        if is_list(missing) and length(missing) == length(cb.short_ids),
          do: :ok,
          else:
            {:fail,
             {:compact_block_missing_count_mismatch, length(missing), length(cb.short_ids)}}

      other ->
        {:fail, {:compact_block_init_unexpected, other}}
    end
  end

  defp strictly_increasing_u16?([], _last), do: true

  defp strictly_increasing_u16?([i | rest], last)
       when is_integer(i) and i > last and i <= 0xFFFF,
       do: strictly_increasing_u16?(rest, i)

  defp strictly_increasing_u16?(_, _), do: false

  defp check_tx_skip_parity(input, {:ok, {%Tx{raw: raw}, rest}}, {:ok, skip_rest}) do
    cond do
      rest != skip_rest ->
        {:fail, {:tx_skip_rest_mismatch, byte_size(rest), byte_size(skip_rest)}}

      byte_size(raw) != byte_size(input) - byte_size(rest) ->
        {:fail, {:tx_raw_size_mismatch, byte_size(raw), byte_size(input) - byte_size(rest)}}

      true ->
        :ok
    end
  end

  defp check_tx_skip_parity(_input, {:error, r1}, {:error, r2}) when r1 == r2, do: :ok

  defp check_tx_skip_parity(_input, dec, skip),
    do: {:fail, {:tx_decode_skip_mismatch, dec, skip}}

  defp check_tx_exact(input, {:ok, {tx, ""}}, {:ok, tx2}) do
    cond do
      tx.txid != tx2.txid or tx.wtxid != tx2.wtxid ->
        {:fail, :tx_exact_id_mismatch}

      IO.iodata_to_binary(Tx.encode(tx2)) != input ->
        {:fail, :tx_roundtrip_mismatch}

      Tx.base_size(tx2) <= 0 or Tx.weight(tx2) < Tx.base_size(tx2) ->
        {:fail, {:tx_bad_sizes, Tx.base_size(tx2), Tx.weight(tx2)}}

      true ->
        :ok
    end
  end

  defp check_tx_exact(_input, {:ok, {_tx, rest}}, {:error, :trailing_data}) when rest != "",
    do: :ok

  defp check_tx_exact(_input, {:error, r}, {:error, r}), do: :ok
  defp check_tx_exact(_input, dec, exact), do: {:fail, {:tx_exact_mismatch, dec, exact}}

  defp check_block_tx_ranges(_input, [], []), do: :ok

  defp check_block_tx_ranges(input, [tx | txs], [{off, len} | ranges]) do
    if off >= 0 and len >= 0 and off + len <= byte_size(input) and
         binary_part(input, off, len) == tx.raw do
      check_block_tx_ranges(input, txs, ranges)
    else
      {:fail, {:block_tx_range_slice_mismatch, {off, len}, byte_size(tx.raw)}}
    end
  end

  defp valid_printable_cmd?(cmd) when byte_size(cmd) <= 12 do
    for(<<c <- cmd>>, reduce: true, do: (ok -> ok and c >= 0x20 and c <= 0x7E))
  end

  defp valid_printable_cmd?(_), do: false

  # Embeds `bin` at the tail of a 64 KiB binary so `:binary.referenced_byte_size/1`
  # is large for any uncopied sub-binary > 64 bytes while keeping exact contents.
  defp pad_slice(bin) do
    len = byte_size(bin)
    padded = <<0::size(@pad_bytes * 8), bin::binary>>
    binary_part(padded, @pad_bytes, len)
  end

  # Deterministic chunking driven by the input's own hash so streaming tests
  # cover 1-byte dribbles, header-boundary splits, and random slices reproducibly.
  defp deterministic_chunks(<<>>), do: []

  defp deterministic_chunks(bin) do
    <<h::64, _::binary>> = :crypto.hash(:sha256, bin)
    do_chunks(bin, h, [])
  end

  defp do_chunks(<<>>, _state, acc), do: Enum.reverse(acc)

  defp do_chunks(bin, state, acc) do
    step =
      case rem(state, 9) do
        0 -> 1
        1 -> 2
        2 -> 3
        3 -> 4
        4 -> 7
        5 -> 16
        6 -> 24
        7 -> 64
        8 -> 257
      end

    take = min(step, byte_size(bin))
    <<chunk::binary-size(^take), rest::binary>> = bin
    next_state = state * 6_364_136_223_846_793_005 + 1 &&& 0xFFFFFFFFFFFFFFFF
    do_chunks(rest, next_state, [chunk | acc])
  end

  # --- Seed Corpus -----------------------------------------------------------

  @doc "Returns a rich, deterministic list of initial seed binaries for `target`."
  def seeds(:v1_frame) do
    msgs = sample_messages()

    valid_frames =
      for m <- msgs do
        {cmd, payload} = Message.encode(m)
        IO.iodata_to_binary(Frame.encode(@magic, cmd, payload))
      end

    multi = IO.iodata_to_binary(Enum.take(valid_frames, 4))
    bad_cksum = <<@magic::binary, "ping", 0::64, 8::little-32, 0::32, 1::little-64>>
    bad_cmd = <<@magic::binary, "pi", 0, "g", 0::64, 0::little-32, 0x5D, 0xF6, 0xE0, 0xE2>>
    oversized = <<@magic::binary, "block", 0::56, 4_000_001::little-32, 0::32>>
    bad_magic = <<0, 1, 2, 3, "verack", 0::48, 0::little-32, 0::32>>

    [<<>>, binary_part(@magic, 0, 2), multi, bad_cksum, bad_cmd, oversized, bad_magic] ++
      valid_frames
  end

  def seeds(:v2_wire) do
    {a, a_out} = new_v2_transport(true)
    {b, <<>>} = new_v2_transport(false)
    {:ok, b, b_out, []} = Transport.received(b, a_out)
    {:ok, a, a_out2, []} = Transport.received(a, b_out)
    {:ok, _b, <<>>, []} = Transport.received(b, a_out2)
    {_a, ping_pkt} = Transport.send_message(a, "ping", <<42::little-64>>)

    v1_ver = IO.iodata_to_binary(Frame.encode(@magic, "version", <<>>))
    wrong_net_v1 = <<0xAA, 0xBB, 0xCC, 0xDD, "version", 0::40, 0::little-32, 0::32>>
    no_term = :binary.copy(<<0x42>>, 64 + 4096 + 16)

    [
      <<0, v1_ver::binary>>,
      <<0, wrong_net_v1::binary>>,
      <<0, a_out::binary, a_out2::binary, ping_pkt::binary>>,
      <<1, b_out::binary>>,
      <<0, no_term::binary>>,
      <<1, no_term::binary>>,
      <<0>>,
      <<1>>
    ]
  end

  def seeds(:v2_plaintext) do
    [
      <<>>,
      # Decoy + short-id ping
      <<1, 3, "abc", 0, 9, 17, 1::little-64>>,
      # Long-type version + unknown short id 255 + empty contents
      <<0, 13, 0, "version", 0::40, 0, 1, 255, 0, 0>>,
      # Short id 37 ("feature")
      <<0, 5, 37, 1, 2, 3, 4>>,
      # Invalid long-type command (embedded NUL)
      <<0, 13, 0, "ab", 0, "cd", 0::56>>
    ] ++
      for id <- [1, 2, 3, 4, 11, 13, 17, 20, 21, 28] do
        <<0, 5, id, 0, 1, 2, 3>>
      end
  end

  def seeds(:message) do
    known_seeds =
      for m <- sample_messages() do
        {cmd, payload} = Message.encode(m)
        idx = Enum.find_index(@known_commands, &(&1 == cmd))
        <<idx, IO.iodata_to_binary(payload)::binary>>
      end

    # Edge cases: pre-BIP31 empty ping, unknown command, truncated version, addrv2 torv2/unknown
    ping_idx = Enum.find_index(@known_commands, &(&1 == "ping"))
    ver_idx = Enum.find_index(@known_commands, &(&1 == "version"))
    addrv2_idx = Enum.find_index(@known_commands, &(&1 == "addrv2"))

    addrv2_edge =
      IO.iodata_to_binary([
        <<3>>,
        # torv2 (net_id 3, len 10) -> skipped
        <<1::little-32, 0, 3, 10, 0::80, 8333::big-16>>,
        # unknown net_id 99 (len 5) -> skipped
        <<2::little-32, 0, 99, 5, 1, 2, 3, 4, 5, 8333::big-16>>,
        # valid i2p (net_id 5, len 32)
        <<3::little-32, 1, 5, 32, 7::256, 0::big-16>>
      ])

    [
      <<ping_idx>>,
      <<ver_idx, 70017::little-signed-32, 1::little-64, 0::little-64, 0::208>>,
      <<addrv2_idx, addrv2_edge::binary>>,
      <<200, "unknowncmd", 1, 2, 3>>
    ] ++ known_seeds
  end

  def seeds(:compact_block) do
    blk = sample_block(true)
    cb = CompactBlock.from_block(blk, 123_456)
    gbt = CompactBlock.encode_getblocktxn(blk.header.hash, [0, 1, 5, 65_535])
    bt = CompactBlock.encode_blocktxn(blk.header.hash, blk.txs)

    [
      <<0, CompactBlock.encode(cb)::binary>>,
      <<1, gbt::binary>>,
      <<2, bt::binary>>,
      <<0>>,
      <<1, 0::256, 0>>,
      <<2, 0::256, 0>>
    ]
  end

  def seeds(:codec_tx) do
    [
      sample_tx(false),
      sample_tx(true),
      # 0-input legacy (ambiguous segwit marker with flag 0)
      <<1::little-32, 0, 0, 0::little-32>>,
      # Superfluous witness record
      <<2::little-32, 0, 1, 1, 0::256, 0::little-32, 0, 0::little-32, 0, 0, 0::little-32>>,
      # Unknown optional tx flag (0x02)
      <<2::little-32, 0, 2, 0, 0, 0::little-32>>,
      # Non-canonical compact size
      <<1::little-32, 253, 1, 0>>,
      <<>>
    ]
  end

  def seeds(:codec_block) do
    genesis = ChainParams.get(:regtest).genesis
    segwit_blk = sample_block(true) |> Block.encode() |> IO.iodata_to_binary()
    legacy_blk = sample_block(false) |> Block.encode() |> IO.iodata_to_binary()
    empty_txs_blk = Header.encode(genesis.header) <> <<0>>

    [
      genesis.raw,
      segwit_blk,
      legacy_blk,
      empty_txs_blk,
      Header.encode(genesis.header),
      <<>>
    ]
  end

  defp sample_tx(witness?) do
    tx = %Tx{
      version: 2,
      inputs: [
        %Tx.In{
          prev_hash: <<1::256>>,
          prev_index: 0,
          script_sig: <<1, 0x51>>,
          sequence: 0xFFFFFFFE,
          witness: if(witness?, do: [<<>>, <<1, 2, 3, 4>>], else: [])
        }
      ],
      outputs: [
        %Tx.Out{value: 50_000, script_pubkey: <<0x00, 0x14, 2::160>>}
      ],
      locktime: 100
    }

    IO.iodata_to_binary(Tx.encode(tx))
  end

  defp sample_block(witness?) do
    {:ok, cb} =
      %Tx{
        version: 2,
        inputs: [
          %Tx.In{
            prev_hash: <<0::256>>,
            prev_index: 0xFFFFFFFF,
            script_sig: <<1, 1>>,
            sequence: 0xFFFFFFFF,
            witness: if(witness?, do: [<<0::256>>], else: [])
          }
        ],
        outputs: [%Tx.Out{value: 50_0000_0000, script_pubkey: <<0x51>>}],
        locktime: 0
      }
      |> Tx.encode()
      |> IO.iodata_to_binary()
      |> Tx.decode_exact()

    {:ok, tx} = sample_tx(witness?) |> Tx.decode_exact()
    h = ChainParams.get(:regtest).genesis.header
    %Block{header: h, txs: [cb, tx]}
  end

  defp sample_messages do
    genesis_h = ChainParams.get(:regtest).genesis.header

    [
      {:version,
       %{
         version: 70017,
         services: 1033,
         time: 1_700_000_000,
         addr_recv: %{services: 1, net: :ipv4, addr: <<127, 0, 0, 1>>, port: 8333},
         nonce: 99,
         user_agent: "/exnode:0.1/",
         start_height: 10,
         relay: true
       }},
      :verack,
      :sendheaders,
      :wtxidrelay,
      :sendaddrv2,
      :getaddr,
      :mempool,
      {:ping, 12345},
      {:pong, 12345},
      {:sendcmpct, %{announce: true, version: 2}},
      {:feefilter, 1000},
      {:getheaders, %{version: 70017, locator: [<<1::256>>, <<2::256>>], hash_stop: <<0::256>>}},
      {:getblocks, %{version: 70017, locator: [<<1::256>>], hash_stop: <<0::256>>}},
      {:headers, [genesis_h]},
      {:inv,
       [
         %{type: :tx, witness: true, hash: <<3::256>>},
         %{type: :block, witness: false, hash: <<4::256>>},
         %{type: :wtx, witness: false, hash: <<5::256>>}
       ]},
      {:getdata, [%{type: :cmpct_block, witness: false, hash: <<6::256>>}]},
      {:notfound, [%{type: :filtered_block, witness: false, hash: <<7::256>>}]},
      {:addr,
       [
         %{time: 1_700_000_000, services: 9, net: :ipv4, addr: <<8, 8, 8, 8>>, port: 8333},
         %{time: 1_700_000_000, services: 1, net: :ipv6, addr: <<1::128>>, port: 8333}
       ]},
      {:addrv2,
       [
         %{time: 1_700_000_000, services: 2057, net: :torv3, addr: <<9::256>>, port: 8333},
         %{time: 1_700_000_000, services: 1, net: :cjdns, addr: <<0xFC, 1::120>>, port: 8333}
       ]},
      {:getcfilters, %{filter_type: 0, start_height: 0, stop_hash: <<8::256>>}},
      {:getcfheaders, %{filter_type: 0, start_height: 0, stop_hash: <<8::256>>}},
      {:getcfcheckpt, %{filter_type: 0, stop_hash: <<8::256>>}}
    ]
  end

  # --- Bitcoin-aware Mutator -------------------------------------------------

  @dictionary [
    @magic,
    ChainParams.get(:mainnet).magic,
    "version" <> <<0, 0, 0, 0, 0>>,
    <<0::80, 0xFFFF::16>>,
    <<0x00, 0x01>>,
    <<0x00, 0x00>>,
    <<0x00, 0x02>>,
    # CompactSize boundaries & non-canonical forms
    <<252>>,
    <<253, 252::little-16>>,
    <<253, 253::little-16>>,
    <<253, 1000::little-16>>,
    <<253, 1001::little-16>>,
    <<253, 2000::little-16>>,
    <<253, 2001::little-16>>,
    <<253, 50_000::little-16>>,
    <<253, 50_001::little-16>>,
    <<253, 65_535::little-16>>,
    <<254, 65_535::little-32>>,
    <<254, 65_536::little-32>>,
    <<254, 100_000::little-32>>,
    <<254, 100_001::little-32>>,
    <<254, 4_000_000::little-32>>,
    <<254, 4_000_001::little-32>>,
    <<254, 0x02000000::little-32>>,
    <<254, 0x02000001::little-32>>,
    <<255, 0xFFFFFFFF::little-64>>,
    <<255, 0x100000000::little-64>>,
    <<255, 0xFFFFFFFFFFFFFFFF::little-64>>,
    <<0xFF, 0xFF, 0xFF, 0xFF>>
  ]
  @dict_tuple List.to_tuple(@dictionary)

  @interesting_bytes {0, 1, 2, 16, 32, 64, 127, 128, 252, 253, 254, 255}

  @doc """
  Applies 1..6 stacked mutations to `bin` using `rng` (a `:rand.state()`).
  Optionally splices from `corpus` (a tuple of binaries) and repairs v1 frame
  checksums when `target == :v1_frame`.
  Returns `{mutated_bin, rng2}`.
  """
  def mutate(bin, rng, opts \\ []) when is_binary(bin) do
    corpus = Keyword.get(opts, :corpus, {bin})
    target = Keyword.get(opts, :target, nil)
    {rounds, rng} = rand_range(rng, 1, 6)

    {out, rng} =
      Enum.reduce(1..rounds, {bin, rng}, fn _, {cur, r} ->
        apply_one_mutation(cur, corpus, r)
      end)

    out =
      if byte_size(out) > @max_fuzz_input_bytes,
        do: binary_part(out, 0, @max_fuzz_input_bytes),
        else: out

    if target == :v1_frame do
      {roll, rng} = rand_range(rng, 1, 4)
      if roll == 1, do: {maybe_repair_v1_frame(out), rng}, else: {out, rng}
    else
      {out, rng}
    end
  end

  defp apply_one_mutation(<<>>, corpus, rng) do
    {choice, rng} = rand_range(rng, 1, 3)

    case choice do
      1 ->
        {idx, rng} = rand_range(rng, 0, tuple_size(@dict_tuple) - 1)
        {elem(@dict_tuple, idx), rng}

      2 ->
        {len, rng} = rand_range(rng, 1, 32)
        rand_bytes(len, rng)

      3 ->
        {idx, rng} = rand_range(rng, 0, max(tuple_size(corpus) - 1, 0))
        {elem(corpus, idx), rng}
    end
  end

  defp apply_one_mutation(bin, corpus, rng) do
    len = byte_size(bin)
    {op, rng} = rand_range(rng, 1, 12)

    case op do
      # 1. Single bit flip
      1 ->
        {pos, rng} = rand_range(rng, 0, len - 1)
        {bit, rng} = rand_range(rng, 0, 7)
        <<pre::binary-size(^pos), byte, post::binary>> = bin
        {<<pre::binary, bxor(byte, 1 <<< bit), post::binary>>, rng}

      # 2. Replace byte with interesting value
      2 ->
        {pos, rng} = rand_range(rng, 0, len - 1)
        {idx, rng} = rand_range(rng, 0, tuple_size(@interesting_bytes) - 1)
        <<pre::binary-size(^pos), _, post::binary>> = bin
        {<<pre::binary, elem(@interesting_bytes, idx), post::binary>>, rng}

      # 3. Byte arithmetic delta (-16..+16)
      3 ->
        {pos, rng} = rand_range(rng, 0, len - 1)
        {delta, rng} = rand_range(rng, -16, 16)
        <<pre::binary-size(^pos), byte, post::binary>> = bin
        {<<pre::binary, band(byte + delta, 0xFF), post::binary>>, rng}

      # 4. Insert random bytes (1..16)
      4 ->
        {pos, rng} = rand_range(rng, 0, len)
        {n, rng} = rand_range(rng, 1, 16)
        {ins, rng} = rand_bytes(n, rng)
        <<pre::binary-size(^pos), post::binary>> = bin
        {<<pre::binary, ins::binary, post::binary>>, rng}

      # 5. Delete a slice
      5 ->
        {pos, rng} = rand_range(rng, 0, len - 1)
        {del, rng} = rand_range(rng, 1, min(len - pos, 64))
        <<pre::binary-size(^pos), _::binary-size(^del), post::binary>> = bin
        {<<pre::binary, post::binary>>, rng}

      # 6. Truncate
      6 ->
        {new_len, rng} = rand_range(rng, 0, len - 1)
        {binary_part(bin, 0, new_len), rng}

      # 7. Inject dictionary token (insert or overwrite)
      7 ->
        {idx, rng} = rand_range(rng, 0, tuple_size(@dict_tuple) - 1)
        tok = elem(@dict_tuple, idx)
        {pos, rng} = rand_range(rng, 0, len)
        {overwrite?, rng} = rand_range(rng, 0, 1)

        if overwrite? == 1 and pos + byte_size(tok) <= len do
          tlen = byte_size(tok)
          <<pre::binary-size(^pos), _::binary-size(^tlen), post::binary>> = bin
          {<<pre::binary, tok::binary, post::binary>>, rng}
        else
          <<pre::binary-size(^pos), post::binary>> = bin
          {<<pre::binary, tok::binary, post::binary>>, rng}
        end

      # 8. Duplicate / repeat a slice (amplification / vector growth)
      8 ->
        {pos, rng} = rand_range(rng, 0, len - 1)
        {slen, rng} = rand_range(rng, 1, min(len - pos, 64))
        {reps, rng} = rand_range(rng, 2, 8)
        slice = binary_part(bin, pos, slen)
        repeated = :binary.copy(slice, reps)
        <<pre::binary-size(^pos), post::binary>> = bin
        {<<pre::binary, repeated::binary, post::binary>>, rng}

      # 9. Splice with another corpus entry
      9 ->
        {cidx, rng} = rand_range(rng, 0, max(tuple_size(corpus) - 1, 0))
        other = elem(corpus, cidx)

        if byte_size(other) == 0 do
          {bin, rng}
        else
          {cut1, rng} = rand_range(rng, 0, len)
          {cut2, rng} = rand_range(rng, 0, byte_size(other))

          {<<binary_part(bin, 0, cut1)::binary,
             binary_part(other, cut2, byte_size(other) - cut2)::binary>>, rng}
        end

      # 10. Overwrite slice with 0x00 or 0xFF
      10 ->
        {pos, rng} = rand_range(rng, 0, len - 1)
        {slen, rng} = rand_range(rng, 1, min(len - pos, 32))
        {fill_b, rng} = rand_range(rng, 0, 1)
        fill = :binary.copy(if(fill_b == 0, do: <<0>>, else: <<0xFF>>), slen)
        <<pre::binary-size(^pos), _::binary-size(^slen), post::binary>> = bin
        {<<pre::binary, fill::binary, post::binary>>, rng}

      # 11. Swap two bytes
      11 when len >= 2 ->
        {p1, rng} = rand_range(rng, 0, len - 1)
        {p2, rng} = rand_range(rng, 0, len - 1)

        if p1 == p2 do
          {bin, rng}
        else
          {lo, hi} = if p1 < p2, do: {p1, p2}, else: {p2, p1}
          mid_len = hi - lo - 1
          <<a::binary-size(^lo), b1, mid::binary-size(^mid_len), b2, c::binary>> = bin
          {<<a::binary, b2, mid::binary, b1, c::binary>>, rng}
        end

      # 12. Append a small random suffix
      _ ->
        {n, rng} = rand_range(rng, 1, 16)
        {suf, rng} = rand_bytes(n, rng)
        {<<bin::binary, suf::binary>>, rng}
    end
  end

  # Repairs the first v1 frame header's magic/length/checksum so byte mutations
  # inside the payload can still pass checksum verification into deeper logic.
  defp maybe_repair_v1_frame(
         <<_m::binary-size(4), cmd::binary-size(12), _len::little-32, _ck::binary-size(4),
           payload::binary>>
       ) do
    <<ck::binary-size(4), _::binary>> = Hash.hash256(payload)
    <<@magic::binary, cmd::binary, byte_size(payload)::little-32, ck::binary, payload::binary>>
  end

  defp maybe_repair_v1_frame(bin), do: bin

  defp rand_range(rng, lo, hi) when lo >= hi, do: {lo, rng}

  defp rand_range(rng, lo, hi) do
    {v, rng2} = :rand.uniform_s(hi - lo + 1, rng)
    {lo + v - 1, rng2}
  end

  defp rand_bytes(n, rng) do
    {bytes, rng2} =
      Enum.map_reduce(1..n, rng, fn _, r ->
        {v, r2} = :rand.uniform_s(256, r)
        {v - 1, r2}
      end)

    {:erlang.list_to_binary(bytes), rng2}
  end

  # --- Delta Minimizer -------------------------------------------------------

  @doc """
  Greedily shrinks a failing `input` for `target` while preserving a failure.
  """
  def minimize(target, input, opts \\ []) when target in @targets and is_binary(input) do
    if check(target, input, opts) == :ok do
      input
    else
      input
      |> shrink_chunks(target, opts, max(div(byte_size(input), 2), 1))
      |> shrink_tail(target, opts)
    end
  end

  defp shrink_chunks(bin, _target, _opts, step) when step < 1 or byte_size(bin) <= 1, do: bin

  defp shrink_chunks(bin, target, opts, step) do
    case try_delete_chunk(bin, target, opts, 0, step) do
      {:shrunk, bin2} ->
        shrink_chunks(bin2, target, opts, min(step, max(div(byte_size(bin2), 2), 1)))

      :unchanged ->
        shrink_chunks(bin, target, opts, div(step, 2))
    end
  end

  defp try_delete_chunk(bin, _target, _opts, pos, _step) when pos >= byte_size(bin),
    do: :unchanged

  defp try_delete_chunk(bin, target, opts, pos, step) do
    del = min(step, byte_size(bin) - pos)
    <<pre::binary-size(^pos), _::binary-size(^del), post::binary>> = bin
    cand = <<pre::binary, post::binary>>

    if check(target, cand, opts) != :ok do
      {:shrunk, cand}
    else
      try_delete_chunk(bin, target, opts, pos + step, step)
    end
  end

  defp shrink_tail(bin, _target, _opts) when byte_size(bin) <= 1, do: bin

  defp shrink_tail(bin, target, opts) do
    cand = binary_part(bin, 0, byte_size(bin) - 1)
    if check(target, cand, opts) != :ok, do: shrink_tail(cand, target, opts), else: bin
  end
end
