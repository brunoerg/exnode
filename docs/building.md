# Building

## Requirements

Erlang/OTP 28 and Elixir 1.19 (pinned in `.tool-versions`;
mise or asdf), CMake and a C compiler, and optionally `liblz4-dev`
(RocksDB compression).

At runtime exnode also needs Perl 5 (its core modules are enough), to lock its
stores. macOS and common Linux distributions include it; minimal container images
may not. Python 3, or `flock` from util-linux on Linux, is used if there is no Perl.

## Bitcoin Core and exnode

Bitcoin Core v32.1 is not part of this repository. The build, several tests
(ported vectors read from Core's sources) and the interop tests expect it in
`vendor/bitcoin` (ignored by git):

```sh
git clone --depth 1 --branch v32.1 https://github.com/bitcoin/bitcoin vendor/bitcoin
git -C vendor/bitcoin rev-parse HEAD   # f0de87f040621468b956f01f526a43a010310501
```

The NIFs can be built against another checkout with `CORE_DIR=<path> mix
compile`, but the tests look for Core in `vendor/bitcoin`.

```sh
# Core v32.1 kernel library (the NIFs link against it)
cd vendor/bitcoin
cmake -B build-kernel -DBUILD_KERNEL_LIB=ON -DBUILD_SHARED_LIBS=ON \
      -DBUILD_DAEMON=OFF -DBUILD_CLI=OFF -DBUILD_TESTS=OFF -DENABLE_WALLET=OFF -DENABLE_IPC=OFF
cmake --build build-kernel -j"$(nproc)"

# optional: bitcoind and bitcoin-cli for the interop tests
cmake -B build -DBUILD_KERNEL_LIB=ON -DBUILD_TESTS=OFF -DENABLE_WALLET=OFF -DENABLE_IPC=OFF
cmake --build build -j"$(nproc)"
cd ../..

mix deps.get
mix compile        # also builds the NIFs (Makefile, via elixir_make)
```

## libbitcoin-system script engine

Optional, for `--script-engine libbitcoin-system`. It needs CMake 3.30 and a C++20
compiler; libbitcoin-system v4.0.10784 is expected in `vendor/libbitcoin-system`
(or `LIBBITCOIN_DIR`):

```sh
git clone --depth 1 --branch v4.0.10784 https://github.com/libbitcoin/libbitcoin-system \
    vendor/libbitcoin-system
git -C vendor/libbitcoin-system rev-parse HEAD   # a106c14c05617702239ce7c966864e0207ecdd89

make libbitcoin    # builds the library
mix compile        # builds its NIF, now that the library exists
mix exnode.node --chain signet --datadir ~/.exnode --script-engine libbitcoin-system
```

`LIBBITCOIN_SECP` selects the secp256k1 implementation: `external` (default) is
libsecp256k1 from the vendored Core sources, `native` is libbitcoin's own. Set it
for both commands, e.g. `export LIBBITCOIN_SECP=native`.
`LIBBITCOIN_JOBS=<n>` limits the parallel compile jobs.

libbitcoin allocates in `noexcept` code: running out of memory during a script
check terminates the VM. libbitcoin-system is licensed under the AGPL v3 with an
additional permission (its `COPYING`), not under exnode's license, and the release
tarball does not include it.

## Reproducible release

`contrib/release/build.sh` builds a self-contained release (Erlang runtime,
NIFs and Core's kernel library included) for Linux in Docker, and anyone
building the same commit gets the same bytes:

```sh
contrib/release/build.sh                            # this machine's architecture
PLATFORM=linux/amd64 contrib/release/build.sh       # or a given one
cat dist/SHA256SUMS                                 # compare with other builders
```

Every input is pinned (`contrib/release/Dockerfile`): the Debian bookworm
image by digest, its packages by snapshot.debian.org date, and the Erlang/OTP,
Elixir, Hex, rebar3 and Bitcoin Core v32.1 sources by hash; Hex packages by
`mix.lock`. The build uses fixed paths and takes its time stamps from the
commit (`SOURCE_DATE_EPOCH`). The `Reproducible release` workflow builds each
change twice on separate runners and fails if the outputs differ.

The tarball needs glibc 2.36 or later (Debian 12, Ubuntu 23.04) and
libstdc++ and liblz4 (present on any Debian or Ubuntu); OpenSSL is linked
in. It does not bundle Perl, which the store lock needs (see [Requirements](#requirements)). Unpack it anywhere and run:

```sh
exnode-<version>-<arch>-linux-gnu/bin/exnoded --chain testnet4 --datadir ~/exnode-testnet4
exnode-<version>-<arch>-linux-gnu/bin/exnode-reconsider --chain testnet4 --datadir ~/exnode-testnet4
exnode-<version>-<arch>-linux-gnu/bin/exnode-restore --chain testnet4 --datadir ~/exnode-testnet4
```

They take the options of `mix exnode.node`, `mix exnode.reconsider`, and
`mix exnode.restore`. The node runs without Erlang distribution, and no cookie
ships with the release.
