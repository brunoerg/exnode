defmodule Exnode.Lab.Chain do
  @moduledoc """
  A regtest chain as a value: blocks 1..height on the genesis block, built
  in memory, no node involved. Every function returns a new chain, so two
  sides of a reorg are two values:

      base = Chain.mine(Chain.new(), 10)
      a = Chain.mine(base, 1)
      b = base |> Chain.fork(8, "b") |> Chain.mine(4)

  The same calls build the same blocks, byte for byte. Coinbases pay to
  P2WSH(OP_TRUE), which anyone can spend (`Exnode.Test.Coins`).
  """
  alias Exnode.ChainParams
  alias Exnode.Codec.{Block, Header}
  alias Exnode.Test.{BlockBuilder, Coins, ScriptAsm}
  alias Exnode.Validation.Connect

  @params ChainParams.get(:regtest)
  @max_headers Exnode.P2P.Message.max_headers_results()

  defstruct height: 0, blocks: %{}, heights: %{}, branch: "", time: nil

  @type t :: %__MODULE__{
          height: non_neg_integer(),
          blocks: %{pos_integer() => Block.t()},
          heights: %{binary() => pos_integer()},
          branch: String.t(),
          time: non_neg_integer() | nil
        }

  @doc """
  The chain holding only the genesis block. `time:` is the unix time of its
  first block (default: a second after genesis). Nodes on a chain whose tip is
  over a day old are in IBD: they announce no blocks and relay no txs.
  """
  def new(opts \\ []), do: %__MODULE__{time: opts[:time]}

  @doc "A new chain that takes a node out of IBD: its first block is an hour old."
  def recent, do: new(time: System.os_time(:second) - 3600)

  @doc "`count` more blocks, each one second after its parent and holding only a coinbase."
  def mine(%__MODULE__{} = chain, count \\ 1) when count >= 0,
    do: Enum.reduce(1..count//1, chain, fn _, chain -> mine_one(chain, []) end)

  @doc "One more block, holding `txs` (whose fees nobody claims)."
  def mine_txs(%__MODULE__{} = chain, txs), do: mine_one(chain, txs)

  @doc "The coinbase output of the block at `height`, spendable 100 blocks later."
  def coin(%__MODULE__{} = chain, height), do: chain |> at(height) |> coinbase() |> Coins.coin()

  defp coinbase(block), do: hd(block.txs)

  @doc """
  The chain cut back to `height`, to mine another branch from there.
  `branch` goes into the coinbases mined from now on: without it the new
  blocks would be the old ones again.
  """
  def fork(%__MODULE__{} = chain, height, branch)
      when height in 0..chain.height//1 and is_binary(branch) and byte_size(branch) in 1..75 do
    blocks = Map.filter(chain.blocks, fn {h, _} -> h <= height end)

    %{
      chain
      | height: height,
        blocks: blocks,
        heights: Map.filter(chain.heights, fn {_, h} -> h <= height end),
        branch: branch
    }
  end

  @doc "The block at `height` (1 or more)."
  def at(%__MODULE__{} = chain, height), do: Map.fetch!(chain.blocks, height)

  @doc "The blocks at `heights`, in that order."
  def slice(%__MODULE__{} = chain, heights), do: Enum.map(heights, &at(chain, &1))

  @doc "The header of the last block, the genesis header for an empty chain."
  def tip(%__MODULE__{height: 0}), do: @params.genesis.header
  def tip(%__MODULE__{} = chain), do: at(chain, chain.height).header

  @doc "The block with this hash, or nil."
  def block(%__MODULE__{} = chain, hash) do
    case chain.heights do
      %{^hash => height} -> at(chain, height)
      _ -> nil
    end
  end

  @doc """
  The answer to a getheaders: up to 2,000 headers after the first `locator`
  hash on this chain (else after genesis), ending at `hash_stop`.
  """
  def headers_after(%__MODULE__{} = chain, locator, hash_stop \\ <<0::256>>) do
    from = Enum.find_value(locator, 0, &chain.heights[&1])
    last = min(chain.height, from + @max_headers)

    last =
      case chain.heights do
        %{^hash_stop => stop} when stop > from -> min(last, stop)
        _ -> last
      end

    for h <- (from + 1)..last//1, do: at(chain, h).header
  end

  defp mine_one(%__MODULE__{} = chain, txs) do
    height = chain.height + 1
    %Header{} = prev = tip(chain)

    # BIP34's height, then the branch as a push (an empty push, OP_0, on the main one).
    script_sig =
      ScriptAsm.parse("#{height}") <> <<byte_size(chain.branch)>> <> chain.branch

    coinbase = fn more_outputs, witness ->
      BlockBuilder.coinbase_with(height, 0,
        script_sig: script_sig,
        outputs: [{Connect.subsidy(height, @params), Coins.p2wsh()} | more_outputs],
        witness: witness
      )
    end

    opts = if height == 1 and chain.time, do: [time: chain.time], else: []

    block =
      if txs == [],
        do: BlockBuilder.build(prev, [coinbase.([], [])], opts),
        else: BlockBuilder.build_segwit(prev, coinbase, txs, opts)

    %{
      chain
      | height: height,
        blocks: Map.put(chain.blocks, height, block),
        heights: Map.put(chain.heights, block.header.hash, height)
    }
  end
end
