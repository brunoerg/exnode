# Builds native code against the pinned Bitcoin Core v32.1 in vendor/bitcoin.
CORE_DIR ?= $(CURDIR)/vendor/bitcoin
KERNEL_INC := $(CORE_DIR)/src/kernel
KERNEL_LIB := $(CORE_DIR)/build-kernel/lib
ERTS_INCLUDE_DIR ?= $(shell erl -noshell -eval 'io:format("~ts/erts-~ts/include", [code:root_dir(), erlang:system_info(version)]), halt().')
PRIV := $(CURDIR)/priv/native

UNAME_S := $(shell uname -s)
CFLAGS ?= -O2 -Wall -Wextra -Werror
# Hardening whatever the toolchain's defaults (some enable none of it),
# kept when CFLAGS is overridden. -U first: some compilers predefine the
# fortify level and a plain -D would be a redefinition (an error with -Werror).
ifeq ($(UNAME_S),Darwin)
HARDEN_CFLAGS := -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2
HARDEN_LDFLAGS :=
NIF_SHARED_LDFLAGS := -shared -undefined dynamic_lookup
else
HARDEN_CFLAGS := -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3
HARDEN_LDFLAGS := -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack
NIF_SHARED_LDFLAGS := -shared
endif
# BUNDLE_KERNEL=1 (release builds): copy libbitcoinkernel into priv/native and
# find it there ($ORIGIN) instead of in the Core checkout, whose absolute path
# would otherwise be written into the binaries.
ifeq ($(BUNDLE_KERNEL),1)
KERNEL_RPATH := $$ORIGIN
# The library under its SONAME, the name the binaries ask the loader for.
KERNEL_SONAME := $(shell objdump -p $(KERNEL_LIB)/libbitcoinkernel.so | awk '/SONAME/ {print $$2}')
KERNEL_BUNDLED := $(PRIV)/$(KERNEL_SONAME)
else
KERNEL_RPATH := $(KERNEL_LIB)
KERNEL_BUNDLED :=
endif

NIF_CFLAGS := $(CFLAGS) $(HARDEN_CFLAGS) -fPIC -std=c11 -I$(ERTS_INCLUDE_DIR) -I$(KERNEL_INC)
NIF_LDFLAGS := $(NIF_SHARED_LDFLAGS) $(HARDEN_LDFLAGS) -L$(KERNEL_LIB) -lbitcoinkernel -Wl,-rpath,'$(KERNEL_RPATH)'

SECP_INC := $(CORE_DIR)/src/secp256k1/include
SECP_LIB := $(CORE_DIR)/build-kernel/src/secp256k1/lib/libsecp256k1.a

ROCKSDB_DIR ?= $(CURDIR)/deps/rocksdb
ROCKSDB_INC := $(ROCKSDB_DIR)/deps/rocksdb/include
ROCKSDB_BUILD := $(ROCKSDB_DIR)/_build/cmake/rocksdb-prefix/src/rocksdb-build
ROCKSDB_LIB := $(ROCKSDB_BUILD)/librocksdb.a
ROCKSDB_LINK_TXT := $(ROCKSDB_BUILD)/CMakeFiles/rocksdb-shared.dir/link.txt
# Extract the exact third-party/system libs (e.g. lz4, uring if found) that
# RocksDB's CMake resolved for its shared target. Do not check WITH_LIBURING
# in CMakeCache.txt: that option defaults to ON even when liburing is absent
# (uring_LIBRARIES=*-NOTFOUND) and RocksDB compiled without io_uring.
ROCKSDB_EXTRA_LIBS := $(shell \
	if [ -f "$(ROCKSDB_LINK_TXT)" ]; then \
		sed -E 's/.*build_version\.cc\.o"?//g' "$(ROCKSDB_LINK_TXT)"; \
	fi)
CXX ?= c++

# libbitcoin-system v4.0.10784, for the optional script engine
# Exnode.ScriptEngine.LibbitcoinSystem. `make libbitcoin` builds the library;
# its NIF is part of `all` only once that library exists. LIBBITCOIN_SECP:
#   external  libsecp256k1, from the pinned Core's sources (default)
#   native    libbitcoin's own secp256k1
# Each has its own build directory, so switching back does not rebuild.
LIBBITCOIN_DIR ?= $(CURDIR)/vendor/libbitcoin-system
LIBBITCOIN_SECP ?= external
LIBBITCOIN_JOBS ?= $(shell getconf _NPROCESSORS_ONLN)
LIBBITCOIN_BUILD := $(LIBBITCOIN_DIR)/build-$(LIBBITCOIN_SECP)
LIBBITCOIN_LIB := $(LIBBITCOIN_BUILD)/libbitcoin-system.a
LIBBITCOIN_SECP_BUILD := $(LIBBITCOIN_DIR)/build-libsecp256k1
LIBBITCOIN_SECP_PREFIX := $(LIBBITCOIN_SECP_BUILD)/install
# The macros are those the library was compiled with (its headers use them).
ifeq ($(LIBBITCOIN_SECP),external)
LIBBITCOIN_DEFS := -DNDEBUG
LIBBITCOIN_LIBS := $(LIBBITCOIN_LIB) $(LIBBITCOIN_SECP_PREFIX)/lib/libsecp256k1.a
LIBBITCOIN_CMAKE_SECP := -Dwith-secp256k1=OFF -DCMAKE_PREFIX_PATH=$(LIBBITCOIN_SECP_PREFIX)
else ifeq ($(LIBBITCOIN_SECP),native)
LIBBITCOIN_DEFS := -DNDEBUG -DWITH_SECP256K1
LIBBITCOIN_LIBS := $(LIBBITCOIN_LIB)
LIBBITCOIN_CMAKE_SECP := -Dwith-secp256k1=ON
else
$(error LIBBITCOIN_SECP must be external or native, not "$(LIBBITCOIN_SECP)")
endif
ifeq ($(UNAME_S),Darwin)
LIBBITCOIN_EXPORTS := -Wl,-exported_symbol,_nif_init
else
LIBBITCOIN_EXPORTS := -Wl,--version-script=native/libbitcoin_nif/exports.map
endif
ifneq ($(wildcard $(LIBBITCOIN_LIB)),)
LIBBITCOIN_NIF := $(PRIV)/libbitcoin_nif.so
else
LIBBITCOIN_NIF :=
endif

all: $(PRIV)/kernel_nif.so $(PRIV)/shadow_validator $(PRIV)/secp_nif.so $(PRIV)/sort_nif.so $(PRIV)/overlay_nif.so $(PRIV)/bitset_nif.so $(PRIV)/fadvise_nif.so $(PRIV)/bulk_ibd_nif.so $(KERNEL_BUNDLED) $(LIBBITCOIN_NIF)

# A regular file (cp -L): no symlinks in the release.
ifeq ($(BUNDLE_KERNEL),1)
$(KERNEL_BUNDLED): $(KERNEL_LIB)/libbitcoinkernel.so
	@test -n "$(KERNEL_SONAME)" || { echo "no SONAME in $<" >&2; exit 1; }
	@mkdir -p $(PRIV)
	cp -L $< $@
endif

# ElligatorSwift for BIP324: the libsecp256k1 built with the pinned Core.
$(PRIV)/secp_nif.so: native/secp_nif/secp_nif.c $(SECP_LIB)
	@mkdir -p $(PRIV)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -fPIC -std=c11 -D_DEFAULT_SOURCE -I$(ERTS_INCLUDE_DIR) -I$(SECP_INC) $< -o $@ $(NIF_SHARED_LDFLAGS) $(HARDEN_LDFLAGS) $(SECP_LIB)

# Key-ordered packed KV records (Exnode.Store.PackedSort): no libraries.
$(PRIV)/sort_nif.so: native/sort_nif/sort_nif.c
	@mkdir -p $(PRIV)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -fPIC -std=c11 -I$(ERTS_INCLUDE_DIR) $< -o $@ $(NIF_SHARED_LDFLAGS) $(HARDEN_LDFLAGS)

# The archive overlay's coin tables (Exnode.Archive.Overlay): no libraries.
$(PRIV)/overlay_nif.so: native/overlay_nif/overlay_nif.c
	@mkdir -p $(PRIV)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -fPIC -std=c11 -D_DEFAULT_SOURCE -I$(ERTS_INCLUDE_DIR) $< -o $@ $(NIF_SHARED_LDFLAGS) $(HARDEN_LDFLAGS)

# Lock-free committed spent-output bitset (Exnode.Archive.SpentBitset): no libraries.
$(PRIV)/bitset_nif.so: native/bitset_nif/bitset_nif.c
	@mkdir -p $(PRIV)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -fPIC -std=c11 -I$(ERTS_INCLUDE_DIR) $< -o $@ $(NIF_SHARED_LDFLAGS) $(HARDEN_LDFLAGS)

# Advisory page-cache eviction for cold archive segments (Exnode.Archive.Fadvise): no libraries.
$(PRIV)/fadvise_nif.so: native/fadvise_nif/fadvise_nif.c
	@mkdir -p $(PRIV)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -fPIC -std=c11 -D_POSIX_C_SOURCE=200809L -I$(ERTS_INCLUDE_DIR) $< -o $@ $(NIF_SHARED_LDFLAGS) $(HARDEN_LDFLAGS)

# Two-phase parallel bulk milestone IBD engine (Exnode.BulkIBD.Native): links
# RocksDB's static library for zero-overhead multi-core native SstFileWriter.
$(PRIV)/bulk_ibd_nif.so: native/bulk_ibd_nif/bulk_ibd_nif.c native/bulk_ibd_nif/sst_writer.cc native/bulk_ibd_nif/sst_writer.h $(ROCKSDB_LIB)
	@mkdir -p $(PRIV)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -fPIC -std=c11 -D_POSIX_C_SOURCE=200809L -I$(ERTS_INCLUDE_DIR) -c native/bulk_ibd_nif/bulk_ibd_nif.c -o $(PRIV)/bulk_ibd_nif.o
	$(CXX) $(CFLAGS) $(HARDEN_CFLAGS) -fPIC -std=c++20 -I$(ROCKSDB_INC) -c native/bulk_ibd_nif/sst_writer.cc -o $(PRIV)/sst_writer.o
	$(CXX) $(PRIV)/bulk_ibd_nif.o $(PRIV)/sst_writer.o $(ROCKSDB_LIB) $(ROCKSDB_EXTRA_LIBS) -lpthread -o $@ $(NIF_SHARED_LDFLAGS) $(HARDEN_LDFLAGS)
	rm -f $(PRIV)/bulk_ibd_nif.o $(PRIV)/sst_writer.o

$(PRIV)/kernel_nif.so: native/kernel_nif/kernel_nif.c $(KERNEL_INC)/bitcoinkernel.h
	@mkdir -p $(PRIV)
	$(CC) $(NIF_CFLAGS) $< -o $@ $(NIF_LDFLAGS)

$(PRIV)/shadow_validator: native/shadow_validator/shadow_validator.c $(KERNEL_INC)/bitcoinkernel.h
	@mkdir -p $(PRIV)
	$(CC) $(CFLAGS) $(HARDEN_CFLAGS) -std=c11 -D_POSIX_C_SOURCE=200809L -I$(KERNEL_INC) $< -o $@ $(HARDEN_LDFLAGS) -L$(KERNEL_LIB) -lbitcoinkernel -Wl,-rpath,'$(KERNEL_RPATH)'

libbitcoin:
	@test -d "$(LIBBITCOIN_DIR)/builds/cmake" || { echo "no libbitcoin-system in $(LIBBITCOIN_DIR) (see docs/building.md)" >&2; exit 1; }
ifeq ($(LIBBITCOIN_SECP),external)
	cmake -S $(CORE_DIR)/src/secp256k1 -B $(LIBBITCOIN_SECP_BUILD) \
	  -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
	  -DCMAKE_INSTALL_PREFIX=$(LIBBITCOIN_SECP_PREFIX) -DCMAKE_INSTALL_LIBDIR=lib \
	  -DSECP256K1_ENABLE_MODULE_RECOVERY=ON -DSECP256K1_BUILD_BENCHMARK=OFF \
	  -DSECP256K1_BUILD_TESTS=OFF -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF
	cmake --build $(LIBBITCOIN_SECP_BUILD) --target install -j$(LIBBITCOIN_JOBS)
endif
	cmake -S $(LIBBITCOIN_DIR)/builds/cmake -B $(LIBBITCOIN_BUILD) \
	  -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
	  -Dwith-tests=OFF -Dwith-console=OFF -Dwith-cuda=OFF $(LIBBITCOIN_CMAKE_SECP)
	cmake --build $(LIBBITCOIN_BUILD) --target libbitcoin-system -j$(LIBBITCOIN_JOBS)

# Names the secp256k1 of the NIF in priv/native: a switch relinks it.
$(PRIV)/.libbitcoin-$(LIBBITCOIN_SECP):
	@mkdir -p $(PRIV)
	rm -f $(PRIV)/.libbitcoin-external $(PRIV)/.libbitcoin-native
	touch $@

$(PRIV)/libbitcoin_nif.so: native/libbitcoin_nif/libbitcoin_nif.cpp native/libbitcoin_nif/exports.map $(LIBBITCOIN_LIB) $(PRIV)/.libbitcoin-$(LIBBITCOIN_SECP)
	$(CXX) $(CFLAGS) $(HARDEN_CFLAGS) $(LIBBITCOIN_DEFS) -fPIC -std=c++20 -I$(ERTS_INCLUDE_DIR) \
	  -isystem $(LIBBITCOIN_DIR)/include -isystem $(LIBBITCOIN_BUILD)/include $< -o $@ \
	  $(NIF_SHARED_LDFLAGS) $(HARDEN_LDFLAGS) $(LIBBITCOIN_EXPORTS) $(LIBBITCOIN_LIBS)

compile_flags.txt:
	printf -- '-std=c11\n-I$(ERTS_INCLUDE_DIR)\n-I$(KERNEL_INC)\n' > $@

clean:
	rm -rf $(PRIV)

.PHONY: all clean libbitcoin
