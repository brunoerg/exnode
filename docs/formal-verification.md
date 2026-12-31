# Formal verification

`formal/` holds models and proofs of the parts where the order of events or the
completeness of a decision table matters most:

- **TLA+ models** (`formal/tla/`) of block download (safety and liveness), reorgs
  and the shadow engine, asynchronous mempool verification, store durability, and
  snapshot rotation and restore with a crash between any two steps. The pinned TLC
  v1.7.4 checks that each spec holds, and that each `*_Buggy*.cfg`, which puts a bug
  back in, fails with exactly the violation it declares.
- **Lean 4 proofs** (`formal/lean/`) over decision tables that
  `mix exnode.export_formal_tables` exports from the compiled production modules.
  CI rejects `sorry` and any axiom beyond Lean's three standard ones.
- **Sync checks** (`scripts/check_model_sync.exs`): the functions a spec models
  exist with the stated arity, every declared property is checked, and the exported
  tables are current.

```sh
bash scripts/run_tla.sh /path/to/tla2tools.jar             # default bounds
bash scripts/run_tla.sh --nightly /path/to/tla2tools.jar   # large bounds
mix exnode.export_formal_tables --check                    # without --check: regenerate
(cd formal/lean && lake build)
elixir scripts/check_model_sync.exs
```

The `formal` job of `.github/workflows/ci.yml` runs these checks on every pull
request, except for the large bounds (`formal/tla/nightly/`), which
`.github/workflows/formal-nightly.yml` checks every night.

`formal/audit/` has tools to run by hand (see its [README](../formal/audit/README.md)):
stress and fault-injection scripts, a probe that breaks the specs to test the checks
themselves, and `MempoolTipMC.tla`. That model shows that a known quirk is harmless:
while `:mempool_update` messages are queued, the `tip_hash` of an empty mempool can
briefly move backwards, but no transaction is admitted at a stale tip, and the
mempool agrees with the chain once the queue is empty.

What this does **not** verify:

- The TLA+ specs are finite models of the protocols, not refinement proofs of the
  Elixir code: the sync checks do not notice a changed function body. The models also
  simplify. The byte cap of block download, for example, is a hard limit in the model
  only: in production hedged requests, compact-block reservations, blocks larger than
  estimated and the earliest missing block may exceed it, while the byte accounting
  stays exact. Download liveness assumes that honest peers beat the timeouts and that
  dropped peers do not reconnect.
- The Lean proofs cover the exported tables, not consensus rules, script execution,
  cryptography or RocksDB. Of the buried softfork heights they prove the order, not
  the values; `test/exnode/chain_params_test.exs` checks mainnet's BIP66 and segwit
  heights.
- That the implementation does what the models say, and survives crashes on real
  RocksDB and NIFs, is up to the ExUnit, `:interop` and `Exnode.Lab` tests. CI also
  compiles most NIFs, and runs the shadow validator, with ASan and UBSan.
