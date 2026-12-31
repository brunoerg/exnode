# exnode

A fault-tolerant Bitcoin full node written in Elixir/OTP.

> **Status: experimental. Do not use it as production ready.**

## Usage

[Build exnode](docs/building.md), then start a testnet4 node:

```sh
mix exnode.node --chain testnet4 --datadir ~/exnode-testnet4 --listen 48333
```

[Running](docs/running.md) covers mainnet, the options and crash recovery.

## Documentation

| Document | Contents |
|---|---|
| [Building](docs/building.md) | Requirements, Bitcoin Core, optional script engine, reproducible release |
| [Running](docs/running.md) | Starting a node, options, recovery |
| [Architecture](docs/architecture.md) | Processes, the path of a block, design decisions |
| [Storage](docs/storage.md) | The archive, durability, snapshots |
| [Testing](docs/testing.md) | Unit, interop and functional tests |
| [Formal verification](docs/formal-verification.md) | TLA+ models, Lean proofs, and their limits |

## License

MIT; see [`LICENSE`](LICENSE). Test vectors, generated seed data and ported
logic from Bitcoin Core are covered by Core's MIT license, reproduced there.
