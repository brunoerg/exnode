defmodule Exnode.Test.P2PFuzz do
  @moduledoc """
  Shared Bitcoin P2P decoder fuzz helpers, seeds, domain invariants, and
  `BeamFuzz.Target` definitions for `v1_frame`, `v2_wire`, `v2_plaintext`,
  `message`, `compact_block`, `codec_tx`, and `codec_block`.

  Powered by `BeamFuzz` (OTP 28 native JIT `:line_counters` coverage-guided
  fuzzer). Run via:

      mix fuzz --time 30 --save-corpus
      mix fuzz compact_block --time 0 --save-corpus
      mix fuzz.cov compact_block --uncovered
      mix fuzz.cmin compact_block
  """
  import Bitwise

  alias BeamFuzz.Oracle
  alias Exnode.ChainParams
  alias Exnode.Codec.{Block, Header, Tx}
  alias Exnode.Crypto.{Hash, Secp}
  alias Exnode.P2P.{CompactBlock, Frame, FrameBuffer, Message, NetAddr}
  alias Exnode.P2P.V2.{Cipher, Transport}

  @magic ChainParams.get(:regtest).magic
  @max_fuzz_input_bytes 131_072

  @default_invariants [
    :no_crash,
    :no_atom_leak,
    {:reductions, floor: 1_500_000, per_byte: 6_000}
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

  @target_modules [
    Exnode.Test.P2PFuzz.V1Frame,
    Exnode.Test.P2PFuzz.V2Wire,
    Exnode.Test.P2PFuzz.V2Plaintext,
    Exnode.Test.P2PFuzz.Message,
    Exnode.Test.P2PFuzz.CompactBlock,
    Exnode.Test.P2PFuzz.CodecTx,
    Exnode.Test.P2PFuzz.CodecBlock
  ]

  def target_modules, do: @target_modules
  def default_invariants, do: @default_invariants
  def dictionary, do: @dictionary
  def max_input_bytes, do: @max_fuzz_input_bytes
  def magic, do: @magic

  @doc "Eagerly initializes cached BIP324 v2 ElligatorSwift public keys."
  def warmup_v2 do
    _ = v2_pub_init()
    _ = v2_pub_resp()
    :ok
  end

  # --- Target runners --------------------------------------------------------

  def run_v1_frame(input) do
    peek = Frame.peek_length(@magic, input)
    dec = Frame.decode(@magic, input)

    with :ok <- check_v1_peek_consistency(peek, dec) do
      sliced = Oracle.pad_slice(input)
      one_shot = drain_v1(FrameBuffer.append(FrameBuffer.new(), sliced))

      chunks = Oracle.deterministic_chunks(input)

      chunked =
        chunks
        |> Enum.reduce_while({FrameBuffer.new(), []}, fn chunk, {fb, acc} ->
          fb = FrameBuffer.append(fb, Oracle.pad_slice(chunk))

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

  def repair_v1_frame(
        <<_m::binary-size(4), cmd::binary-size(12), _len::little-32, _ck::binary-size(4),
          payload::binary>>
      ) do
    <<ck::binary-size(4), _::binary>> = Hash.hash256(payload)
    <<@magic::binary, cmd::binary, byte_size(payload)::little-32, ck::binary, payload::binary>>
  end

  def repair_v1_frame(bin), do: bin

  def run_v2_wire(<<>>), do: :ok

  def run_v2_wire(<<mode, wire::binary>>) do
    initiating = (mode &&& 1) == 1
    {t1, _out1} = new_v2_transport(initiating)
    {t2, _out2} = new_v2_transport(initiating)

    res_whole = run_v2_chunks(t1, [Oracle.pad_slice(wire)])

    res_chunked =
      run_v2_chunks(t2, Enum.map(Oracle.deterministic_chunks(wire), &Oracle.pad_slice/1))

    with :ok <- validate_v2_result(res_whole),
         :ok <- validate_v2_result(res_chunked),
         :ok <- compare_v2_results(res_whole, res_chunked) do
      :ok
    end
  end

  def run_v2_plaintext(input) do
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

    res_whole = run_v2_chunks(receiver, [Oracle.pad_slice(wire)])
    {_sender2, receiver2} = established_v2_pair()

    res_chunked =
      run_v2_chunks(receiver2, Enum.map(Oracle.deterministic_chunks(wire), &Oracle.pad_slice/1))

    with :ok <- validate_v2_result(res_whole),
         :ok <- validate_v2_result(res_chunked),
         :ok <- compare_v2_results(res_whole, res_chunked),
         :ok <- validate_v2_plaintext_delivery(res_whole, expected_outcomes) do
      :ok
    end
  end

  def run_message(<<>>), do: :ok

  def run_message(<<sel, rest::binary>>) do
    {cmd, payload} = select_command(sel, rest)
    sliced = Oracle.pad_slice(payload)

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

  def run_compact_block(<<>>), do: :ok

  def run_compact_block(<<sel, rest::binary>>) do
    sliced = Oracle.pad_slice(rest)
    mempool_mode = sel >>> 2 &&& 0x03
    segwit_active = (sel &&& 0x10) == 0

    case sel &&& 0x03 do
      0 ->
        case CompactBlock.decode(sliced) do
          {:ok, %CompactBlock{} = cb} ->
            with :ok <- Oracle.check_detached(cb.header.raw, :compact_block_header),
                 :ok <- check_prefilled_detached(cb.prefilled),
                 :ok <- check_compact_block_roundtrip(cb),
                 :ok <- check_compact_block_reconstruction(cb, mempool_mode, segwit_active) do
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
            re = CompactBlock.encode_blocktxn(hash, txs)

            case CompactBlock.decode_blocktxn(re) do
              {:ok, ^hash, txs2} when length(txs2) == length(txs) -> :ok
              other -> {:fail, {:blocktxn_roundtrip_mismatch, other}}
            end

          {:error, :malformed} ->
            :ok

          other ->
            {:fail, {:unexpected_blocktxn_result, other}}
        end

      3 ->
        case Block.decode_exact(sliced) do
          {:ok, %Block{txs: [_ | _]} = blk} ->
            nonce = :erlang.phash2({sel, byte_size(sliced)})
            cb = CompactBlock.from_block(blk, nonce)
            wire = CompactBlock.encode(cb)

            case CompactBlock.decode(Oracle.pad_slice(wire)) do
              {:ok, %CompactBlock{} = cb2} ->
                with :ok <- check_from_block_parity(cb, cb2),
                     :ok <- check_from_block_reconstruction(blk, cb2, mempool_mode, segwit_active) do
                  :ok
                end

              other ->
                {:fail, {:from_block_decode_failed, other}}
            end

          {:ok, %Block{txs: []}} ->
            :ok

          {:error, _} ->
            :ok
        end
    end
  end

  def run_codec_tx(input) do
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

  def run_codec_block(input) do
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

  # --- Domain helper checks --------------------------------------------------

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
    with :ok <- Oracle.check_own_rest(fb.data, :v1_remainder) do
      check_v1_events_detached(events)
    end
  end

  defp check_v1_retention({:error, _reason, events}), do: check_v1_events_detached(events)

  defp check_v1_events_detached(events) do
    Enum.reduce_while(events, :ok, fn
      {:ok, _cmd, payload}, :ok ->
        case Oracle.check_detached(payload, :v1_payload, min_size: 0, max_slack: 4_096) do
          :ok -> {:cont, :ok}
          err -> {:halt, err}
        end

      _, :ok ->
        {:cont, :ok}
    end)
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
    with :ok <- Oracle.check_own_rest(t.buf, :v2_buf_remainder) do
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
    if out1 == out2 and m1 == m2 and byte_size(b1) >= 16 and byte_size(b2) >= 16 and
         binary_part(b1, 0, 16) == binary_part(b2, 0, 16) do
      :ok
    else
      {:fail, {:v2_v1_fallback_mismatch, {byte_size(b1), out1, m1}, {byte_size(b2), out2, m2}}}
    end
  end

  defp compare_v2_results({:error, r1, _out1, m1}, {:error, r2, _out2, m2}) do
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
  defp split_v2_packets(bin), do: do_split_v2_packets(bin, 0, [])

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
    cmd_len = min(rem(sel, 13), byte_size(rest))
    <<cmd::binary-size(^cmd_len), payload::binary>> = rest
    {cmd, payload}
  end

  defp check_decoded_message("version", {:version, v}) do
    if is_binary(v.user_agent) and byte_size(v.user_agent) <= 256 do
      Oracle.check_detached(v.user_agent, :version_user_agent)
    else
      {:fail, {:bad_version_user_agent, v.user_agent}}
    end
  end

  defp check_decoded_message(cmd, {tag, addrs})
       when cmd in ["addr", "addrv2"] and tag in [:addr, :addrv2] and is_list(addrs) do
    if length(addrs) > Message.max_addr_to_send() do
      {:fail, {:addr_exceeded_max, length(addrs)}}
    else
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
      case Oracle.check_detached(raw, :compact_block_prefilled_tx) do
        :ok -> {:cont, :ok}
        err -> {:halt, err}
      end
    end)
  end

  defp check_compact_block_roundtrip(cb) do
    re = CompactBlock.encode(cb)

    case CompactBlock.decode(re) do
      {:ok, %CompactBlock{} = cb2} ->
        if cb2.nonce == cb.nonce and cb2.short_ids == cb.short_ids and
             length(cb2.prefilled) == length(cb.prefilled) do
          :ok
        else
          {:fail, :compact_block_roundtrip_mismatch}
        end

      other ->
        {:fail, {:compact_block_roundtrip_decode_failed, other}}
    end
  end

  defp check_compact_block_reconstruction(cb, mempool_mode, segwit_active) do
    pool_tx = fallback_sample_tx(cb)

    match_fn = fn _keys, short_ids ->
      case mempool_mode do
        0 ->
          %{}

        1 ->
          # Simulate mempool hit on first short_id and collision on second.
          case short_ids do
            [id1, id2 | _] -> %{id1 => pool_tx, id2 => :collided}
            [id1] -> %{id1 => pool_tx}
            [] -> %{}
          end

        2 ->
          # Simulate every short_id colliding in the mempool.
          Map.new(short_ids, &{&1, :collided})

        3 ->
          # Simulate mempool filling all short_ids (capped to keep fuzz runs fast).
          short_ids |> Enum.take(16) |> Map.new(&{&1, pool_tx})
      end
    end

    case CompactBlock.init(cb, match_fn) do
      :invalid ->
        :ok

      :failed ->
        :ok

      {:ok, partial} ->
        gaps = CompactBlock.missing(partial)

        cond do
          not is_list(gaps) or length(gaps) > length(cb.short_ids) ->
            {:fail, {:compact_block_missing_bounds, length(gaps), length(cb.short_ids)}}

          true ->
            # Wrong missing count must always be rejected as :invalid.
            bad_fill =
              if gaps == [],
                do: CompactBlock.fill(partial, [pool_tx], segwit_active),
                else: CompactBlock.fill(partial, [], segwit_active)

            if bad_fill != :invalid do
              {:fail, {:compact_block_bad_fill_not_invalid, bad_fill}}
            else
              if length(gaps) <= 16 do
                missing_txs = List.duplicate(pool_tx, length(gaps))

                fill_res =
                  if segwit_active,
                    do: CompactBlock.fill(partial, missing_txs),
                    else: CompactBlock.fill(partial, missing_txs, false)

                case fill_res do
                  {:ok, %Block{}} -> :ok
                  :failed -> :ok
                  other -> {:fail, {:compact_block_fill_unexpected, other}}
                end
              else
                :ok
              end
            end
        end

      other ->
        {:fail, {:compact_block_init_unexpected, other}}
    end
  end

  defp check_from_block_parity(cb, cb2) do
    if cb2.nonce == cb.nonce and cb2.short_ids == cb.short_ids and
         length(cb2.prefilled) == length(cb.prefilled) do
      :ok
    else
      {:fail, :from_block_roundtrip_mismatch}
    end
  end

  defp check_from_block_reconstruction(blk, cb, mempool_mode, segwit_active) do
    [_cb_tx | rest_txs] = blk.txs

    match_fn = fn {k0, k1}, wanted_ids ->
      wanted = MapSet.new(wanted_ids)

      rest_txs
      |> Enum.with_index()
      |> Enum.reduce(%{}, fn {tx, idx}, acc ->
        sid = CompactBlock.short_id(k0, k1, tx.wtxid)

        if MapSet.member?(wanted, sid) do
          case mempool_mode do
            0 -> acc
            1 when rem(idx, 2) == 0 -> Map.put(acc, sid, tx)
            1 -> acc
            2 when idx == 0 -> Map.put(acc, sid, :collided)
            2 -> Map.put(acc, sid, tx)
            3 -> Map.put(acc, sid, tx)
          end
        else
          acc
        end
      end)
    end

    case CompactBlock.init(cb, match_fn) do
      :failed ->
        # Short-id collision inside the block itself.
        :ok

      {:ok, partial} ->
        gaps = CompactBlock.missing(partial)
        txs_tuple = List.to_tuple(blk.txs)
        missing_txs = Enum.map(gaps, &elem(txs_tuple, &1))

        case CompactBlock.fill(partial, missing_txs, segwit_active) do
          {:ok, %Block{} = rebuilt} ->
            if IO.iodata_to_binary(Block.encode(rebuilt)) ==
                 IO.iodata_to_binary(Block.encode(blk)) do
              :ok
            else
              {:fail, :from_block_rebuilt_mismatch}
            end

          :failed ->
            # Expected when the mutated block fails merkle root, witness commitment,
            # or 64-byte non-coinbase mutation checks.
            if CompactBlock.mutated?(blk, segwit_active) do
              :ok
            else
              {:fail, :from_block_fill_unexpected_failed}
            end

          other ->
            {:fail, {:from_block_fill_unexpected, other}}
        end

      other ->
        {:fail, {:from_block_init_unexpected, other}}
    end
  end

  defp fallback_sample_tx(%CompactBlock{prefilled: [{_, %Tx{} = tx} | _]}), do: tx

  defp fallback_sample_tx(_cb) do
    case :persistent_term.get({__MODULE__, :sample_tx_struct}, nil) do
      nil ->
        {:ok, tx} = sample_tx(false) |> Tx.decode_exact()
        :persistent_term.put({__MODULE__, :sample_tx_struct}, tx)
        tx

      tx ->
        tx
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

  # --- Seed Corpus -----------------------------------------------------------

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
      <<1, 3, "abc", 0, 9, 17, 1::little-64>>,
      <<0, 13, 0, "version", 0::40, 0, 1, 255, 0, 0>>,
      <<0, 5, 37, 1, 2, 3, 4>>,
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

    ping_idx = Enum.find_index(@known_commands, &(&1 == "ping"))
    ver_idx = Enum.find_index(@known_commands, &(&1 == "version"))
    addrv2_idx = Enum.find_index(@known_commands, &(&1 == "addrv2"))

    addrv2_edge =
      IO.iodata_to_binary([
        <<3>>,
        <<1::little-32, 0, 3, 10, 0::80, 8333::big-16>>,
        <<2::little-32, 0, 99, 5, 1, 2, 3, 4, 5, 8333::big-16>>,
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
    genesis = ChainParams.get(:regtest).genesis
    segwit_blk = sample_block(true)
    legacy_blk = sample_block(false)
    cb = CompactBlock.from_block(segwit_blk, 123_456)
    gbt = CompactBlock.encode_getblocktxn(segwit_blk.header.hash, [0, 1, 5, 65_535])
    bt = CompactBlock.encode_blocktxn(segwit_blk.header.hash, segwit_blk.txs)
    cb_raw = CompactBlock.encode(cb)

    [
      # Mode 0: cmpctblock across mempool modes (0=empty, 4=hit+collide, 8=all-collide, 12=fill)
      <<0, cb_raw::binary>>,
      <<4, cb_raw::binary>>,
      <<8, cb_raw::binary>>,
      <<12, cb_raw::binary>>,
      <<16, cb_raw::binary>>,
      # Mode 1: getblocktxn
      <<1, gbt::binary>>,
      # Mode 2: blocktxn
      <<2, bt::binary>>,
      # Mode 3: full Block -> from_block -> encode -> decode -> init -> fill reconstruction
      <<3, genesis.raw::binary>>,
      <<7, IO.iodata_to_binary(Block.encode(segwit_blk))::binary>>,
      <<11, IO.iodata_to_binary(Block.encode(legacy_blk))::binary>>,
      <<15, IO.iodata_to_binary(Block.encode(segwit_blk))::binary>>,
      <<19, genesis.raw::binary>>,
      # Minimal / edge seeds
      <<0>>,
      <<1, 0::256, 0>>,
      <<2, 0::256, 0>>,
      <<3>>
    ]
  end

  def seeds(:codec_tx) do
    [
      sample_tx(false),
      sample_tx(true),
      <<1::little-32, 0, 0, 0::little-32>>,
      <<2::little-32, 0, 1, 1, 0::256, 0::little-32, 0, 0::little-32, 0, 0, 0::little-32>>,
      <<2::little-32, 0, 2, 0, 0, 0::little-32>>,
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
end

defmodule Exnode.Test.P2PFuzz.V1Frame do
  use BeamFuzz.Target,
    name: "v1_frame",
    modules: [Exnode.P2P.Frame, Exnode.P2P.FrameBuffer],
    invariants: Exnode.Test.P2PFuzz.default_invariants(),
    dictionary: Exnode.Test.P2PFuzz.dictionary(),
    max_input_bytes: Exnode.Test.P2PFuzz.max_input_bytes()

  @impl true
  def seeds, do: Exnode.Test.P2PFuzz.seeds(:v1_frame)

  @impl true
  def run(input), do: Exnode.Test.P2PFuzz.run_v1_frame(input)

  @impl true
  def repair(input), do: Exnode.Test.P2PFuzz.repair_v1_frame(input)
end

defmodule Exnode.Test.P2PFuzz.V2Wire do
  use BeamFuzz.Target,
    name: "v2_wire",
    modules: [
      Exnode.P2P.V2.Transport,
      Exnode.P2P.V2.Cipher,
      Exnode.P2P.Frame,
      Exnode.P2P.FrameBuffer
    ],
    invariants: Exnode.Test.P2PFuzz.default_invariants(),
    dictionary: Exnode.Test.P2PFuzz.dictionary(),
    max_input_bytes: Exnode.Test.P2PFuzz.max_input_bytes()

  @impl true
  def warmup, do: Exnode.Test.P2PFuzz.warmup_v2()

  @impl true
  def seeds, do: Exnode.Test.P2PFuzz.seeds(:v2_wire)

  @impl true
  def run(input), do: Exnode.Test.P2PFuzz.run_v2_wire(input)
end

defmodule Exnode.Test.P2PFuzz.V2Plaintext do
  use BeamFuzz.Target,
    name: "v2_plaintext",
    modules: [
      Exnode.P2P.V2.Transport,
      Exnode.P2P.V2.Cipher,
      Exnode.P2P.Frame,
      Exnode.P2P.FrameBuffer
    ],
    invariants: Exnode.Test.P2PFuzz.default_invariants(),
    dictionary: Exnode.Test.P2PFuzz.dictionary(),
    max_input_bytes: Exnode.Test.P2PFuzz.max_input_bytes()

  @impl true
  def warmup, do: Exnode.Test.P2PFuzz.warmup_v2()

  @impl true
  def seeds, do: Exnode.Test.P2PFuzz.seeds(:v2_plaintext)

  @impl true
  def run(input), do: Exnode.Test.P2PFuzz.run_v2_plaintext(input)
end

defmodule Exnode.Test.P2PFuzz.Message do
  use BeamFuzz.Target,
    name: "message",
    modules: [
      Exnode.P2P.Message,
      Exnode.P2P.NetAddr,
      Exnode.Codec.CompactSize,
      Exnode.Codec.Header
    ],
    invariants: Exnode.Test.P2PFuzz.default_invariants(),
    dictionary: Exnode.Test.P2PFuzz.dictionary(),
    max_input_bytes: Exnode.Test.P2PFuzz.max_input_bytes()

  @impl true
  def seeds, do: Exnode.Test.P2PFuzz.seeds(:message)

  @impl true
  def run(input), do: Exnode.Test.P2PFuzz.run_message(input)
end

defmodule Exnode.Test.P2PFuzz.CompactBlock do
  use BeamFuzz.Target,
    name: "compact_block",
    modules: [
      Exnode.P2P.CompactBlock,
      Exnode.Codec.CompactSize,
      Exnode.Codec.Header,
      Exnode.Codec.Tx,
      Exnode.Codec.Block
    ],
    invariants: Exnode.Test.P2PFuzz.default_invariants(),
    dictionary: Exnode.Test.P2PFuzz.dictionary(),
    max_input_bytes: Exnode.Test.P2PFuzz.max_input_bytes()

  @impl true
  def seeds, do: Exnode.Test.P2PFuzz.seeds(:compact_block)

  @impl true
  def run(input), do: Exnode.Test.P2PFuzz.run_compact_block(input)
end

defmodule Exnode.Test.P2PFuzz.CodecTx do
  use BeamFuzz.Target,
    name: "codec_tx",
    modules: [Exnode.Codec.Tx, Exnode.Codec.CompactSize],
    invariants: Exnode.Test.P2PFuzz.default_invariants(),
    dictionary: Exnode.Test.P2PFuzz.dictionary(),
    max_input_bytes: Exnode.Test.P2PFuzz.max_input_bytes()

  @impl true
  def seeds, do: Exnode.Test.P2PFuzz.seeds(:codec_tx)

  @impl true
  def run(input), do: Exnode.Test.P2PFuzz.run_codec_tx(input)
end

defmodule Exnode.Test.P2PFuzz.CodecBlock do
  use BeamFuzz.Target,
    name: "codec_block",
    modules: [
      Exnode.Codec.Block,
      Exnode.Codec.Header,
      Exnode.Codec.Tx,
      Exnode.Codec.CompactSize
    ],
    invariants: Exnode.Test.P2PFuzz.default_invariants(),
    dictionary: Exnode.Test.P2PFuzz.dictionary(),
    max_input_bytes: Exnode.Test.P2PFuzz.max_input_bytes()

  @impl true
  def seeds, do: Exnode.Test.P2PFuzz.seeds(:codec_block)

  @impl true
  def run(input), do: Exnode.Test.P2PFuzz.run_codec_block(input)
end
