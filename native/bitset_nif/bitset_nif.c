/*
 * Lock-free concurrent native bitset for committed spent output IDs
 * (Exnode.Archive.SpentBitset).
 *
 * Output IDs in the archive are dense 0-based monotonic integers (~3.4B on
 * mainnet = ~405 MiB at 1 bit/output). Maintaining this bitset in RAM on fresh
 * IBD eliminates 100% of RocksDB `:spends` multi_get lookups from Prefetch
 * and Archive.resolve_committed.
 *
 * Layout: 2-level fixed radix directory (top[128] -> mid[128] -> chunk[8192 u64]):
 * - Each chunk covers 524,288 outputs (64 KiB).
 * - Capacity: 128 * 128 * 524,288 = 8,589,934,592 outputs (8.5B).
 * - Initial allocation: 0 chunk bytes (only ~1 KiB resource struct).
 * - Chunks are allocated lazily under write_lock, published with release
 *   semantics, and freed only in the resource destructor once all references
 *   (archive + readers) are gone.
 * - Reads (`filter_spent_nif`) are 100% lock-free acquire loads: zero rwlock
 *   contention across 12+ prefetch workers.
 */
#include <erl_nif.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define CHUNK_WORDS_SHIFT 13u
#define CHUNK_WORDS       (1u << CHUNK_WORDS_SHIFT) /* 8192 uint64_t = 64 KiB */
#define CHUNK_BITS_SHIFT  (CHUNK_WORDS_SHIFT + 6u)  /* 19 -> 524,288 bits/chunk */
#define CHUNK_BITS_MASK   ((1u << CHUNK_BITS_SHIFT) - 1u)

#define MID_SHIFT         7u
#define MID_LEN           (1u << MID_SHIFT)         /* 128 */
#define MID_MASK          (MID_LEN - 1u)
#define TOP_LEN           128u

#define MAX_CHUNKS        ((uint64_t)TOP_LEN * (uint64_t)MID_LEN)
#define MAX_BITS          (MAX_CHUNKS << CHUNK_BITS_SHIFT) /* 8,589,934,592 */

typedef struct {
    _Atomic uint64_t words[CHUNK_WORDS];
} bitset_chunk_t;

typedef struct {
    _Atomic(bitset_chunk_t *) chunks[MID_LEN];
} bitset_mid_t;

typedef struct {
    ErlNifMutex *write_lock;
    _Atomic(bitset_mid_t *) top[TOP_LEN];
    _Atomic size_t allocated_bytes;
} bitset_t;

static ErlNifResourceType *bitset_type;
static ERL_NIF_TERM atom_ok, atom_out_of_range, atom_fallback;

static void bitset_dtor(ErlNifEnv *env, void *obj) {
    (void)env;
    bitset_t *bs = obj;
    for (uint32_t ti = 0; ti < TOP_LEN; ti++) {
        bitset_mid_t *mid = atomic_load_explicit(&bs->top[ti], memory_order_relaxed);
        if (!mid) continue;
        for (uint32_t mi = 0; mi < MID_LEN; mi++) {
            bitset_chunk_t *c = atomic_load_explicit(&mid->chunks[mi], memory_order_relaxed);
            if (c) free(c);
        }
        free(mid);
    }
    if (bs->write_lock) enif_mutex_destroy(bs->write_lock);
}

static ERL_NIF_TERM enomem(ErlNifEnv *env) {
    return enif_raise_exception(env, enif_make_atom(env, "enomem"));
}

static int get_bs(ErlNifEnv *env, ERL_NIF_TERM t, bitset_t **bs) {
    return enif_get_resource(env, t, bitset_type, (void **)bs);
}

static ERL_NIF_TERM nif_new(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc; (void)argv;
    bitset_t *bs = enif_alloc_resource(bitset_type, sizeof(bitset_t));
    if (!bs) return enomem(env);
    memset(bs, 0, sizeof(*bs));
    atomic_init(&bs->allocated_bytes, 0);
    bs->write_lock = enif_mutex_create("exnode_bitset_w");
    if (!bs->write_lock) {
        enif_release_resource(bs);
        return enomem(env);
    }
    ERL_NIF_TERM t = enif_make_resource(env, bs);
    enif_release_resource(bs);
    return t;
}

static bitset_chunk_t *ensure_chunk(bitset_t *bs, uint64_t cid) {
    uint32_t ti = (uint32_t)(cid >> MID_SHIFT);
    uint32_t mi = (uint32_t)(cid & MID_MASK);
    bitset_mid_t *mid = atomic_load_explicit(&bs->top[ti], memory_order_relaxed);
    if (!mid) {
        mid = calloc(1, sizeof(bitset_mid_t));
        if (!mid) return NULL;
        atomic_store_explicit(&bs->top[ti], mid, memory_order_release);
        size_t cur = atomic_load_explicit(&bs->allocated_bytes, memory_order_relaxed);
        atomic_store_explicit(&bs->allocated_bytes, cur + sizeof(bitset_mid_t), memory_order_relaxed);
    }
    bitset_chunk_t *c = atomic_load_explicit(&mid->chunks[mi], memory_order_relaxed);
    if (!c) {
        c = calloc(1, sizeof(bitset_chunk_t));
        if (!c) return NULL;
        atomic_store_explicit(&mid->chunks[mi], c, memory_order_release);
        size_t cur = atomic_load_explicit(&bs->allocated_bytes, memory_order_relaxed);
        atomic_store_explicit(&bs->allocated_bytes, cur + sizeof(bitset_chunk_t), memory_order_relaxed);
    }
    return c;
}

/* set_many(bs, [out_id, ...]) -> :ok | :out_of_range */
static ERL_NIF_TERM nif_set_many(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    bitset_t *bs;
    if (!get_bs(env, argv[0], &bs) || !enif_is_list(env, argv[1])) return enif_make_badarg(env);

    /* Validate all ids first so badarg or out_of_range leaves bitset clean. */
    ERL_NIF_TERM cur = argv[1], head, tail;
    while (enif_get_list_cell(env, cur, &head, &tail)) {
        ErlNifUInt64 id;
        if (!enif_get_uint64(env, head, &id)) return enif_make_badarg(env);
        if (id >= MAX_BITS) return atom_out_of_range;
        cur = tail;
    }

    enif_mutex_lock(bs->write_lock);
    cur = argv[1];
    int oom = 0;
    while (enif_get_list_cell(env, cur, &head, &tail)) {
        ErlNifUInt64 id;
        enif_get_uint64(env, head, &id);
        uint64_t cid = id >> CHUNK_BITS_SHIFT;
        bitset_chunk_t *c = ensure_chunk(bs, cid);
        if (!c) {
            oom = 1;
            break;
        }
        uint32_t w = (uint32_t)((id & CHUNK_BITS_MASK) >> 6);
        uint64_t mask = 1ULL << (id & 63u);
        atomic_fetch_or_explicit(&c->words[w], mask, memory_order_release);
        cur = tail;
    }
    enif_mutex_unlock(bs->write_lock);
    if (oom) return enomem(env);
    return atom_ok;
}

/* clear_many(bs, [out_id, ...]) -> :ok */
static ERL_NIF_TERM nif_clear_many(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    bitset_t *bs;
    if (!get_bs(env, argv[0], &bs) || !enif_is_list(env, argv[1])) return enif_make_badarg(env);

    ERL_NIF_TERM cur = argv[1], head, tail;
    while (enif_get_list_cell(env, cur, &head, &tail)) {
        ErlNifUInt64 id;
        if (!enif_get_uint64(env, head, &id)) return enif_make_badarg(env);
        cur = tail;
    }

    enif_mutex_lock(bs->write_lock);
    cur = argv[1];
    while (enif_get_list_cell(env, cur, &head, &tail)) {
        ErlNifUInt64 id;
        enif_get_uint64(env, head, &id);
        if (id < MAX_BITS) {
            uint64_t cid = id >> CHUNK_BITS_SHIFT;
            bitset_mid_t *mid = atomic_load_explicit(&bs->top[cid >> MID_SHIFT], memory_order_relaxed);
            if (mid) {
                bitset_chunk_t *c = atomic_load_explicit(&mid->chunks[cid & MID_MASK], memory_order_relaxed);
                if (c) {
                    uint32_t w = (uint32_t)((id & CHUNK_BITS_MASK) >> 6);
                    uint64_t mask = ~(1ULL << (id & 63u));
                    atomic_fetch_and_explicit(&c->words[w], mask, memory_order_release);
                }
            }
        }
        cur = tail;
    }
    enif_mutex_unlock(bs->write_lock);
    return atom_ok;
}

/* filter_spent(bs, [out_id, ...]) -> {:ok, [spent_out_id, ...]} | :fallback
 * 100% lock-free acquire loads; safe to call concurrently from all prefetch workers. */
static ERL_NIF_TERM nif_filter_spent(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    bitset_t *bs;
    if (!get_bs(env, argv[0], &bs) || !enif_is_list(env, argv[1])) return enif_make_badarg(env);

    ERL_NIF_TERM spent = enif_make_list(env, 0);
    ERL_NIF_TERM cur = argv[1], head, tail;
    while (enif_get_list_cell(env, cur, &head, &tail)) {
        ErlNifUInt64 id;
        if (!enif_get_uint64(env, head, &id)) return enif_make_badarg(env);
        if (id >= MAX_BITS) return atom_fallback;
        uint64_t cid = id >> CHUNK_BITS_SHIFT;
        bitset_mid_t *mid = atomic_load_explicit(&bs->top[cid >> MID_SHIFT], memory_order_acquire);
        if (mid) {
            bitset_chunk_t *c = atomic_load_explicit(&mid->chunks[cid & MID_MASK], memory_order_acquire);
            if (c) {
                uint32_t w = (uint32_t)((id & CHUNK_BITS_MASK) >> 6);
                uint64_t word = atomic_load_explicit(&c->words[w], memory_order_acquire);
                if ((word >> (id & 63u)) & 1ULL) {
                    spent = enif_make_list_cell(env, head, spent);
                }
            }
        }
        cur = tail;
    }
    return enif_make_tuple2(env, atom_ok, spent);
}

static ERL_NIF_TERM nif_bytes(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    bitset_t *bs;
    if (!get_bs(env, argv[0], &bs)) return enif_make_badarg(env);
    size_t bytes = atomic_load_explicit(&bs->allocated_bytes, memory_order_relaxed);
    return enif_make_uint64(env, bytes);
}

static int load(ErlNifEnv *env, void **priv, ERL_NIF_TERM info) {
    (void)priv; (void)info;
    bitset_type = enif_open_resource_type(env, NULL, "exnode_spent_bitset", bitset_dtor, ERL_NIF_RT_CREATE, NULL);
    if (!bitset_type) return 1;
    atom_ok = enif_make_atom(env, "ok");
    atom_out_of_range = enif_make_atom(env, "out_of_range");
    atom_fallback = enif_make_atom(env, "fallback");
    return 0;
}

static ErlNifFunc funcs[] = {
    {"new_nif", 0, nif_new, 0},
    {"set_many_nif", 2, nif_set_many, 0},
    {"clear_many_nif", 2, nif_clear_many, 0},
    {"filter_spent_nif", 2, nif_filter_spent, 0},
    {"bytes_nif", 1, nif_bytes, 0},
};

ERL_NIF_INIT(Elixir.Exnode.Archive.SpentBitset, funcs, load, NULL, NULL, NULL)
