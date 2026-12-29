# Manual formal-verification tools

A reference model and scripts from the formal verification audit. CI runs none of
them; the checks that gate a change are `scripts/check_model_sync.exs`,
`scripts/run_tla.sh` and the Lean build. Run every command from the repository root.

| Path | Purpose |
|---|---|
| `tla/MempoolTipMC.tla` and its 3 configs | Why it is harmless that the mempool's `tip_hash` can briefly regress |
| `driver.exs` | Random operations on the real `Exnode.P2P.BlockDownload`, checking its bookkeeping after each one |
| `snapshot_faults.exs` | Crash and fault injection into the snapshot code, on real RocksDB |
| `probe.sh` | Breaks the specs on purpose, to check that the gates notice |
| `stub_nif.c` | NIF library without functions, to load modules without building their native code |

## `tla/MempoolTipMC.tla`

An empty mempool takes the chain's live tip when it admits a transaction, so its tip
can be ahead of `:mempool_update` messages still in its queue, and go back when it
handles them. The model shows that nothing is ever admitted at a stale tip, and that
the mempool agrees with the chain once the queue is empty.

    cd formal/audit/tla
    java -cp /path/to/tla2tools.jar tlc2.TLC -config MempoolTipMC_safety.cfg MempoolTipMC.tla

- `MempoolTipMC_safety.cfg`: the current code. Passes.
- `MempoolTipMC_regress.cfg`: must fail with `TipNeverRegresses`, the regression itself.
- `MempoolTipMC_fixed.cfg`: a tip that never goes back. Passes, but relies on tips being
  increasing numbers, which does not carry over to reorgs, so it is not a proposed change.

## `driver.exs`

    MIX_ENV=test mix run --no-start formal/audit/driver.exs <hedge|nohedge> <cancel|nocancel> [sequences] [operations]

Prints a summary and always exits 0: read `viol`, which counts, per check and operation,
how often the operation broke the check. It must be empty with `nohedge`. With `hedge`,
`{:hedged_only_requested, :received}` is expected: a hedge keeps its reservation until
the block is released, also while the block is being checked. `max_over` is how far the
reserved bytes went above `max_bytes`, which only gates normal picks.

## `snapshot_faults.exs`

    MIX_ENV=test mix run --no-start formal/audit/snapshot_faults.exs

Exits 0 if every check passes. The cases are described at the top of the file.

## `probe.sh`

    TLA_JAR=/path/to/tla2tools.jar formal/audit/probe.sh /path/to/scratch-copy [probe...]

Edits files, so it only accepts a separate, unmodified copy of the repository, in which
`mix compile` must work. It compares the result of both gates with the expected one for
each probe and exits 1 on any difference. The probe `body` documents a known gap: the
gates do not notice a changed function body, which is up to the ExUnit tests.
