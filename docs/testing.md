# Testing

```sh
mix test                      # everything, including the bitcoind interop tests
mix test --exclude interop    # without bitcoind
```

The interop tests (tagged `:interop`) run exnode against bitcoind v32.1 on
regtest. They need `vendor/bitcoin/build/bin/bitcoind` and are skipped
without it. Core's own test data is ported where it exists (script vectors
through the kernel, BIP324 packets, eviction cases, block filters, an
invalid-block corpus). Many tests were mutation-checked: a rule was broken on
purpose to confirm that a test fails.

Tests can run several nodes in one VM. Each node owns a mockable
[`Exnode.Clock`](../lib/exnode/clock.ex) value, keeping wall time and monotonic
timeouts distinct. Tests advance that clock and explicitly tick periodic work
to exercise expiry, trickle and timeouts without changing another node's clock.
Message barriers control worker/reorg interleavings. Archive/model properties,
Core differential tests and replay/store/index digests complement ordinary
example tests; they check state transitions and recovery as well as happy paths.

Functional tests are written as scenarios on
[`Exnode.Lab`](../test/support/lab.ex): whole nodes, scripted peers and a clock the
test owns, observed through P2P and RPC only. Each step returns once the nodes
are idle, so scenarios neither sleep nor poll. A node can also be bitcoind or
exnode as an OS process; such a net runs on real time, and checks wait. A
`matrix` runs one scenario with exnode and bitcoind in every role, bitcoind in
all of them included, which tests the scenario itself. Its option `differs` marks
a known difference from Core, and fails once the difference is gone.
Random programs of blocks, forks, txs, connections and restarts are checked
against a model (`Exnode.Lab.Random`); a failure is shrunk to a short program,
and `LAB_RUNS=500 mix test test/exnode/functional/random_test.exs` runs more.
`LAB_COVERAGE=1 mix test test/exnode/functional` lists the RPC methods and P2P
messages no scenario exercises. A failed scenario leaves a
`timeline.log` of every message, RPC call, clock move and log event in its
`tmp` directory.

The TLA+ models and Lean proofs are described in [Formal verification](formal-verification.md).
