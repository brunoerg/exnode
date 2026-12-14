/*
 * The archive overlay's tables in native memory (Exnode.Archive.Overlay):
 * `coins`, outpoint => {gen, coin}, and `spent`, the outpoints spent by
 * uncommitted blocks. The role of Bitcoin Core's CCoinsViewCache map
 * (coins.h CCoinsMap), optimized for low RSS on 16 GB RAM hosts and
 * lock-contention-free multi-core prefetching:
 *
 * - 32 independent hash shards indexed by the top 5 bits of salted SipHash-1-3,
 *   each with its own ErlNifRWLock and compact 8-byte open-addressing slots
 *   ({uint32_t h32; uint32_t handle;}). Sharding cuts table_resize transient
 *   memory spikes by 64x (32 shards x 2x smaller slots) and eliminates
 *   cross-core rwlock cache-line ping-pong across prefetch workers.
 * - Global slab pools for standard 32-byte txid coins:
 *     * small slab (spk_len <= 26: P2WPKH 22B, P2SH 23B, P2PKH 25B) = 96 B/coin
 *     * med slab   (spk_len <= 34: P2TR 34B, P2WSH 34B)             = 104 B/coin
 *     * heap fallback for oversized scripts (>34B) or non-32B keys
 *   Zero per-entry malloc header overhead for >99% of mainnet UTXOs; empty
 *   1024-entry slab chunks are freed back to the OS immediately.
 * - Intrusive doubly-linked FIFO list across all live coins (8 bytes/coin via
 *   32-bit slab/heap handles), eliminating the Elixir `ov.gens` queue and its
 *   dead-outpoint retention completely. Spending a coin unlinks it in O(1);
 *   eviction drops oldest committed live coins (`gen <= flushed`) in O(evicted).
 * - Compact bump-allocated 36-byte slab chunks for uncommitted `spent` entries
 *   (32-byte txids), freed in bulk at commit.
 *
 * Concurrency:
 * - Readers (`lookup`, `try_lookup`, `member`, `gen_of`) acquire ONLY the
 *   target shard's ErlNifRWLock (shared read lock) and never touch the writer
 *   mutex or FIFO links. Two-level slab directories never move once allocated,
 *   and a chunk is never freed while any shard still holds a handle into it,
 *   so readers are 100% data-race-free.
 * - Writers (`apply`, `evict_to_budget`, `drop`, `clear`) serialize via
 *   `write_lock` (uncontended: single archive owner) and take individual shard
 *   write locks only while mutating that shard.
 * - `info` reads relaxed atomics without locking.
 *
 * Packed formats (big-endian integers, as Elixir's bit syntax writes them):
 *   outpoints: <<len::8, txid::binary-size(len), vout::32>>...
 *   coins:     <<len::8, txid, vout::32, output_id::64, value::64,
 *                height::32, coinbase::8, spk_len::32, spk::binary>>...
 * Every record is bounds-checked before anything is changed: a malformed
 * binary is badarg and leaves the tables as they were.
 */
#include <errno.h>
#include <erl_nif.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

static int fill_random(void *buf, size_t len) {
#if defined(__APPLE__)
    return getentropy(buf, len) == 0;
#else
    unsigned char *p = buf;
    while (len > 0) {
        ssize_t r = getrandom(p, len, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return 0;
        }
        p += (size_t)r;
        len -= (size_t)r;
    }
    return 1;
#endif
}

/* --- Handle encoding -------------------------------------------------------- */

#define HANDLE_EMPTY 0x00000000u
#define HANDLE_TOMB  0x00000001u
#define HANDLE_NONE  0xFFFFFFFFu

#define CLS_SMALL    0u
#define CLS_MED      1u
#define CLS_HEAP     2u
#define CLS_ID       3u

#define HANDLE_CLS(h) ((h) >> 30)
#define HANDLE_IDX(h) (((h) & 0x3FFFFFFFu) - 2u)
#define MAKE_HANDLE(cls, idx) (((uint32_t)(cls) << 30) | ((uint32_t)(idx) + 2u))
/* Largest idx where (idx + 2) fits inside the 30-bit index field without
 * overflowing into the 2-bit class tag (1,073,741,821 entries per class). */
#define MAX_HANDLE_IDX ((1u << 30) - 3u)

static inline int handle_live(uint32_t h) {
    return h != HANDLE_EMPTY && h != HANDLE_TOMB;
}

/* --- Slab & heap entry layouts ---------------------------------------------- */

#define SMALL_SPK_MAX 26u
#define MED_SPK_MAX   34u

typedef struct {
    uint64_t output_id;
    uint64_t value;
    uint32_t gen;
    uint32_t vout;
    uint32_t height;
    uint32_t fifo_prev;
    uint32_t fifo_next;
    uint8_t  coinbase;
    uint8_t  spk_len;
    unsigned char key[32];
    unsigned char spk[SMALL_SPK_MAX];
} coin_small_t; /* 96 bytes */

typedef struct {
    uint64_t output_id;
    uint64_t value;
    uint32_t gen;
    uint32_t vout;
    uint32_t height;
    uint32_t fifo_prev;
    uint32_t fifo_next;
    uint8_t  coinbase;
    uint8_t  spk_len;
    unsigned char key[32];
    unsigned char spk[MED_SPK_MAX];
} coin_med_t; /* 104 bytes */

typedef struct {
    uint64_t output_id;
    uint32_t gen;
    uint32_t vout;
    uint32_t fifo_prev;
    uint32_t fifo_next;
    unsigned char key[32];
} coin_id_t; /* 56 bytes: compact ID-only entry for milestone IBD */

typedef struct {
    uint64_t output_id;
    uint64_t value;
    uint32_t gen;
    uint32_t vout;
    uint32_t height;
    uint32_t fifo_prev;
    uint32_t fifo_next;
    uint32_t spk_len;
    uint8_t  coinbase;
    uint8_t  key_len;
    uint8_t  id_only;
    unsigned char data[]; /* key, then script */
} coin_heap_t;

static inline size_t heap_coin_alloc_size(const coin_heap_t *e) {
    return (sizeof(coin_heap_t) + e->key_len + e->spk_len + 15u) & ~(size_t)15u;
}

/* Spent entry layouts (uncommitted spend mask; bulk-freed at commit). */
#define SPENT_CLS_32  0u
#define SPENT_CLS_VAR 1u

typedef struct {
    uint32_t gen;
    uint32_t vout;
    unsigned char key[32];
} spent_32_t; /* 40 bytes */

typedef struct {
    uint32_t gen;
    uint32_t vout;
    uint8_t  key_len;
    unsigned char key[];
} spent_var_t;

static inline size_t spent_var_alloc_size(const spent_var_t *e) {
    return (sizeof(spent_var_t) + e->key_len + 15u) & ~(size_t)15u;
}

/* --- Two-level chunked slab pool (coins: small & med) ----------------------- */

/* 1024 entries/chunk (96 KiB small, 104 KiB med), 1024 mid x 1024 top ->
 * up to 1,073,741,824 entries per class without ever moving directory arrays. */
#define SLAB_CHUNK_SHIFT 10u
#define SLAB_CHUNK_LEN   (1u << SLAB_CHUNK_SHIFT)
#define SLAB_CHUNK_MASK  (SLAB_CHUNK_LEN - 1u)
#define SLAB_MID_SHIFT   10u
#define SLAB_MID_LEN     (1u << SLAB_MID_SHIFT)
#define SLAB_MID_MASK    (SLAB_MID_LEN - 1u)
#define SLAB_TOP_LEN     1024u
/* Leave out the very last chunk so every slot idx <= MAX_HANDLE_IDX. */
#define SLAB_MAX_CHUNKS  ((SLAB_TOP_LEN * SLAB_MID_LEN) - 1u)

typedef struct {
    uint16_t used;
    uint16_t bump;
    uint16_t free_head; /* 0..SLAB_CHUNK_LEN-1, or 0xFFFF */
    uint16_t in_avail;
    int32_t  avail_prev;
    int32_t  avail_next;
    /* Followed by SLAB_CHUNK_LEN elements of elem_size (8-byte aligned). */
    unsigned char elems[];
} slab_chunk_t;

#define SLAB_FREE_NONE 0xFFFFu

typedef struct {
    _Atomic(slab_chunk_t *) chunks[SLAB_MID_LEN];
} slab_mid_t;

typedef struct {
    size_t elem_size;
    _Atomic(slab_mid_t *) top[SLAB_TOP_LEN];
    int32_t avail_head; /* head of chunks with free space, or -1 */
    uint32_t next_chunk_id;
    uint32_t *free_chunk_ids;
    uint32_t free_chunk_len;
    uint32_t free_chunk_cap;
    size_t live_count;
} slab_pool_t;

static void slab_pool_init(slab_pool_t *p, size_t elem_size) {
    memset(p, 0, sizeof(*p));
    p->elem_size = elem_size;
    p->avail_head = -1;
}

static inline slab_chunk_t *slab_get_chunk_reader(const slab_pool_t *p, uint32_t chunk_id) {
    slab_mid_t *mid = atomic_load_explicit(&p->top[chunk_id >> SLAB_MID_SHIFT], memory_order_acquire);
    return atomic_load_explicit(&mid->chunks[chunk_id & SLAB_MID_MASK], memory_order_acquire);
}

static inline void *slab_get_elem_reader(const slab_pool_t *p, uint32_t idx) {
    slab_chunk_t *c = slab_get_chunk_reader(p, idx >> SLAB_CHUNK_SHIFT);
    return c->elems + (size_t)(idx & SLAB_CHUNK_MASK) * p->elem_size;
}

static inline slab_chunk_t *slab_get_chunk_writer(slab_pool_t *p, uint32_t chunk_id) {
    slab_mid_t *mid = atomic_load_explicit(&p->top[chunk_id >> SLAB_MID_SHIFT], memory_order_relaxed);
    return atomic_load_explicit(&mid->chunks[chunk_id & SLAB_MID_MASK], memory_order_relaxed);
}

static inline void *slab_get_elem_writer(slab_pool_t *p, uint32_t idx) {
    slab_chunk_t *c = slab_get_chunk_writer(p, idx >> SLAB_CHUNK_SHIFT);
    return c->elems + (size_t)(idx & SLAB_CHUNK_MASK) * p->elem_size;
}

static void slab_avail_push(slab_pool_t *p, int32_t cid, slab_chunk_t *c) {
    if (c->in_avail) return;
    c->in_avail = 1;
    c->avail_prev = -1;
    c->avail_next = p->avail_head;
    if (p->avail_head >= 0) {
        slab_chunk_t *h = slab_get_chunk_writer(p, (uint32_t)p->avail_head);
        h->avail_prev = cid;
    }
    p->avail_head = cid;
}

static void slab_avail_remove(slab_pool_t *p, int32_t cid, slab_chunk_t *c) {
    if (!c->in_avail) return;
    if (c->avail_prev >= 0) {
        slab_chunk_t *prev = slab_get_chunk_writer(p, (uint32_t)c->avail_prev);
        prev->avail_next = c->avail_next;
    } else if (p->avail_head == cid) {
        p->avail_head = c->avail_next;
    }
    if (c->avail_next >= 0) {
        slab_chunk_t *next = slab_get_chunk_writer(p, (uint32_t)c->avail_next);
        next->avail_prev = c->avail_prev;
    }
    c->in_avail = 0;
    c->avail_prev = -1;
    c->avail_next = -1;
}

static int slab_alloc_chunk(slab_pool_t *p, uint32_t *out_cid) {
    uint32_t cid;
    int reused = 0;
    if (p->free_chunk_len > 0) {
        cid = p->free_chunk_ids[--p->free_chunk_len];
        reused = 1;
    } else {
        if (p->next_chunk_id >= SLAB_MAX_CHUNKS) return 0;
        cid = p->next_chunk_id;
    }
    uint32_t ti = cid >> SLAB_MID_SHIFT;
    uint32_t mi = cid & SLAB_MID_MASK;
    slab_mid_t *mid = atomic_load_explicit(&p->top[ti], memory_order_relaxed);
    if (!mid) {
        mid = calloc(1, sizeof(slab_mid_t));
        if (!mid) {
            if (reused) p->free_chunk_ids[p->free_chunk_len++] = cid;
            return 0;
        }
        atomic_store_explicit(&p->top[ti], mid, memory_order_release);
    }
    slab_chunk_t *c = malloc(sizeof(slab_chunk_t) + (size_t)SLAB_CHUNK_LEN * p->elem_size);
    if (!c) {
        if (reused) p->free_chunk_ids[p->free_chunk_len++] = cid;
        return 0;
    }
    c->used = 0;
    c->bump = 0;
    c->free_head = SLAB_FREE_NONE;
    c->in_avail = 0;
    c->avail_prev = -1;
    c->avail_next = -1;
    atomic_store_explicit(&mid->chunks[mi], c, memory_order_release);
    if (!reused) p->next_chunk_id++;
    slab_avail_push(p, (int32_t)cid, c);
    *out_cid = cid;
    return 1;
}

static int slab_alloc(slab_pool_t *p, uint32_t *out_idx, void **out_ptr) {
    if (p->avail_head < 0) {
        uint32_t cid;
        if (!slab_alloc_chunk(p, &cid)) return 0;
    }
    int32_t cid = p->avail_head;
    slab_chunk_t *c = slab_get_chunk_writer(p, (uint32_t)cid);
    uint16_t slot;
    if (c->free_head != SLAB_FREE_NONE) {
        slot = c->free_head;
        uint16_t next;
        memcpy(&next, c->elems + (size_t)slot * p->elem_size, sizeof(next));
        c->free_head = next;
    } else {
        slot = c->bump++;
    }
    c->used++;
    p->live_count++;
    if (c->used == SLAB_CHUNK_LEN) {
        slab_avail_remove(p, cid, c);
    }
    *out_idx = ((uint32_t)cid << SLAB_CHUNK_SHIFT) | (uint32_t)slot;
    *out_ptr = c->elems + (size_t)slot * p->elem_size;
    return 1;
}

static void slab_free(slab_pool_t *p, uint32_t idx) {
    uint32_t cid = idx >> SLAB_CHUNK_SHIFT;
    uint16_t slot = (uint16_t)(idx & SLAB_CHUNK_MASK);
    slab_chunk_t *c = slab_get_chunk_writer(p, cid);
    c->used--;
    p->live_count--;
    if (c->used == 0) {
        slab_avail_remove(p, (int32_t)cid, c);
        slab_mid_t *mid = atomic_load_explicit(&p->top[cid >> SLAB_MID_SHIFT], memory_order_relaxed);
        atomic_store_explicit(&mid->chunks[cid & SLAB_MID_MASK], NULL, memory_order_relaxed);
        free(c);
        if (p->free_chunk_len == p->free_chunk_cap) {
            uint32_t new_cap = p->free_chunk_cap ? p->free_chunk_cap * 2u : 64u;
            uint32_t *nf = realloc(p->free_chunk_ids, (size_t)new_cap * sizeof(uint32_t));
            if (nf) {
                p->free_chunk_ids = nf;
                p->free_chunk_cap = new_cap;
            }
        }
        if (p->free_chunk_len < p->free_chunk_cap) {
            p->free_chunk_ids[p->free_chunk_len++] = cid;
        }
        return;
    }
    uint16_t prev_head = c->free_head;
    memcpy(c->elems + (size_t)slot * p->elem_size, &prev_head, sizeof(prev_head));
    c->free_head = slot;
    slab_avail_push(p, (int32_t)cid, c);
}

/* Caller must hold all shard write locks (or be in destructor). */
static void slab_pool_clear(slab_pool_t *p) {
    for (uint32_t ti = 0; ti < SLAB_TOP_LEN; ti++) {
        slab_mid_t *mid = atomic_load_explicit(&p->top[ti], memory_order_relaxed);
        if (!mid) continue;
        for (uint32_t mi = 0; mi < SLAB_MID_LEN; mi++) {
            slab_chunk_t *c = atomic_load_explicit(&mid->chunks[mi], memory_order_relaxed);
            if (c) free(c);
        }
        free(mid);
        atomic_store_explicit(&p->top[ti], NULL, memory_order_relaxed);
    }
    free(p->free_chunk_ids);
    size_t elem_size = p->elem_size;
    slab_pool_init(p, elem_size);
}

/* --- Three-level pointer directory for heap overflow coins ------------------ */

/* 1024 top x 1024 mid x 1024 leaf = up to MAX_HANDLE_IDX (~1.07B) entries,
 * matching the slab pools so mainnet P2PK / bare-multisig / Stamps UTXOs
 * (spk_len > 34) can never hit a low fixed cap. Allocated lazily (8 KiB/node). */
#define HEAP_LEAF_SHIFT 10u
#define HEAP_LEAF_LEN   (1u << HEAP_LEAF_SHIFT)
#define HEAP_LEAF_MASK  (HEAP_LEAF_LEN - 1u)
#define HEAP_MID_SHIFT  10u
#define HEAP_MID_LEN    (1u << HEAP_MID_SHIFT)
#define HEAP_MID_MASK   (HEAP_MID_LEN - 1u)
#define HEAP_TOP_SHIFT  (HEAP_MID_SHIFT + HEAP_LEAF_SHIFT)
#define HEAP_TOP_LEN    1024u
#define HEAP_MAX_ELEMS  MAX_HANDLE_IDX

typedef struct {
    _Atomic(void *) ptrs[HEAP_LEAF_LEN];
} heap_leaf_t;

typedef struct {
    _Atomic(heap_leaf_t *) leaves[HEAP_MID_LEN];
} heap_mid_t;

typedef struct {
    _Atomic(heap_mid_t *) top[HEAP_TOP_LEN];
    uint32_t next_id;
    uint32_t *free_ids;
    uint32_t free_len;
    uint32_t free_cap;
    size_t live_bytes;
} heap_pool_t;

static void heap_pool_init(heap_pool_t *hp) {
    memset(hp, 0, sizeof(*hp));
}

static inline void *heap_pool_get_reader(const heap_pool_t *hp, uint32_t idx) {
    heap_mid_t *mid = atomic_load_explicit(&hp->top[idx >> HEAP_TOP_SHIFT], memory_order_acquire);
    heap_leaf_t *leaf =
        atomic_load_explicit(&mid->leaves[(idx >> HEAP_LEAF_SHIFT) & HEAP_MID_MASK], memory_order_acquire);
    return atomic_load_explicit(&leaf->ptrs[idx & HEAP_LEAF_MASK], memory_order_acquire);
}

static inline void *heap_pool_get_writer(const heap_pool_t *hp, uint32_t idx) {
    heap_mid_t *mid = atomic_load_explicit(&hp->top[idx >> HEAP_TOP_SHIFT], memory_order_relaxed);
    heap_leaf_t *leaf =
        atomic_load_explicit(&mid->leaves[(idx >> HEAP_LEAF_SHIFT) & HEAP_MID_MASK], memory_order_relaxed);
    return atomic_load_explicit(&leaf->ptrs[idx & HEAP_LEAF_MASK], memory_order_relaxed);
}

static int heap_pool_put(heap_pool_t *hp, void *ptr, size_t alloc_bytes, uint32_t *out_idx) {
    uint32_t idx;
    int reused = 0;
    if (hp->free_len > 0) {
        idx = hp->free_ids[--hp->free_len];
        reused = 1;
    } else {
        if (hp->next_id >= HEAP_MAX_ELEMS) return 0;
        idx = hp->next_id;
    }
    uint32_t ti = idx >> HEAP_TOP_SHIFT;
    uint32_t mi = (idx >> HEAP_LEAF_SHIFT) & HEAP_MID_MASK;
    uint32_t li = idx & HEAP_LEAF_MASK;
    heap_mid_t *mid = atomic_load_explicit(&hp->top[ti], memory_order_relaxed);
    if (!mid) {
        mid = calloc(1, sizeof(heap_mid_t));
        if (!mid) {
            if (reused) hp->free_ids[hp->free_len++] = idx;
            return 0;
        }
        atomic_store_explicit(&hp->top[ti], mid, memory_order_release);
    }
    heap_leaf_t *leaf = atomic_load_explicit(&mid->leaves[mi], memory_order_relaxed);
    if (!leaf) {
        leaf = calloc(1, sizeof(heap_leaf_t));
        if (!leaf) {
            if (reused) hp->free_ids[hp->free_len++] = idx;
            return 0;
        }
        atomic_store_explicit(&mid->leaves[mi], leaf, memory_order_release);
    }
    atomic_store_explicit(&leaf->ptrs[li], ptr, memory_order_release);
    if (!reused) hp->next_id++;
    hp->live_bytes += alloc_bytes;
    *out_idx = idx;
    return 1;
}

static void heap_pool_free(heap_pool_t *hp, uint32_t idx, size_t alloc_bytes) {
    heap_mid_t *mid = atomic_load_explicit(&hp->top[idx >> HEAP_TOP_SHIFT], memory_order_relaxed);
    heap_leaf_t *leaf =
        atomic_load_explicit(&mid->leaves[(idx >> HEAP_LEAF_SHIFT) & HEAP_MID_MASK], memory_order_relaxed);
    uint32_t li = idx & HEAP_LEAF_MASK;
    void *ptr = atomic_load_explicit(&leaf->ptrs[li], memory_order_relaxed);
    atomic_store_explicit(&leaf->ptrs[li], NULL, memory_order_relaxed);
    free(ptr);
    hp->live_bytes -= alloc_bytes;
    if (hp->free_len == hp->free_cap) {
        uint32_t new_cap = hp->free_cap ? hp->free_cap * 2u : 64u;
        uint32_t *nf = realloc(hp->free_ids, (size_t)new_cap * sizeof(uint32_t));
        if (nf) {
            hp->free_ids = nf;
            hp->free_cap = new_cap;
        }
    }
    if (hp->free_len < hp->free_cap) {
        hp->free_ids[hp->free_len++] = idx;
    }
}

static void heap_pool_clear(heap_pool_t *hp) {
    for (uint32_t ti = 0; ti < HEAP_TOP_LEN; ti++) {
        heap_mid_t *mid = atomic_load_explicit(&hp->top[ti], memory_order_relaxed);
        if (!mid) continue;
        for (uint32_t mi = 0; mi < HEAP_MID_LEN; mi++) {
            heap_leaf_t *leaf = atomic_load_explicit(&mid->leaves[mi], memory_order_relaxed);
            if (!leaf) continue;
            for (uint32_t li = 0; li < HEAP_LEAF_LEN; li++) {
                void *ptr = atomic_load_explicit(&leaf->ptrs[li], memory_order_relaxed);
                if (ptr) free(ptr);
            }
            free(leaf);
        }
        free(mid);
        atomic_store_explicit(&hp->top[ti], NULL, memory_order_relaxed);
    }
    free(hp->free_ids);
    heap_pool_init(hp);
}

/* --- Compact open-addressing shard tables ----------------------------------- */

#define NUM_SHARDS    32u
#define SHARD_SHIFT   59u
#define SHARD_MIN_CAP 64u

typedef struct {
    uint32_t h32;
    uint32_t handle; /* HANDLE_EMPTY, HANDLE_TOMB, or live handle */
} slot_t; /* 8 bytes */

typedef struct {
    slot_t *slots;
    size_t cap;
    size_t size;
    size_t tombs;
} table_t;

typedef struct {
    ErlNifRWLock *lock;
    table_t coins;
    table_t spent;
    /* Pad to 128 bytes (2 cache lines) to eliminate false sharing across shards. */
    char pad[128 - (sizeof(ErlNifRWLock *) + 2 * sizeof(table_t)) % 128];
} shard_t;

typedef struct {
    ErlNifMutex *write_lock;
    uint64_t k0, k1; /* SipHash-1-3 key */

    shard_t shards[NUM_SHARDS];

    /* Global pools (allocated/freed under write_lock; read under shard rlock). */
    slab_pool_t small_pool;
    slab_pool_t med_pool;
    slab_pool_t id_pool;
    heap_pool_t heap_coins;
    slab_pool_t spent32_pool;
    heap_pool_t spent_var;

    /* Global intrusive FIFO of live coins (accessed only under write_lock). */
    uint32_t fifo_head;
    uint32_t fifo_tail;
    uint32_t last_inserted_gen;
    uint32_t max_live_gen;
    uint32_t max_spent_gen;
    int out_of_order;

    /* Exact live counters (updated under write_lock, read atomically by info). */
    _Atomic size_t coins_size;
    _Atomic size_t spent_size;
    _Atomic size_t slot_bytes;
    _Atomic size_t entry_bytes;
} overlay_t;

static ErlNifResourceType *overlay_type;
static ERL_NIF_TERM atom_ok, atom_spent, atom_unknown, atom_busy, atom_true, atom_false, atom_nil;
static ERL_NIF_TERM k_output_id, k_value, k_script_pubkey, k_height, k_coinbase;

/* --- SipHash-1-3 (Core crypto/siphash.h SipHasher13 role) ------------------- */

#define ROTL(x, b) (uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))
#define SIPROUND                                                                  \
    do {                                                                          \
        v0 += v1; v1 = ROTL(v1, 13); v1 ^= v0; v0 = ROTL(v0, 32);                 \
        v2 += v3; v3 = ROTL(v3, 16); v3 ^= v2;                                    \
        v0 += v3; v3 = ROTL(v3, 21); v3 ^= v0;                                    \
        v2 += v1; v1 = ROTL(v1, 17); v1 ^= v2; v2 = ROTL(v2, 32);                 \
    } while (0)

static inline uint64_t load64le(const unsigned char *p) {
    uint64_t v;
    memcpy(&v, p, 8);
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    v = __builtin_bswap64(v);
#endif
    return v;
}

static uint64_t hash_op(const overlay_t *ov, const unsigned char *key, size_t len, uint32_t vout) {
    uint64_t v0 = 0x736f6d6570736575ULL ^ ov->k0, v1 = 0x646f72616e646f6dULL ^ ov->k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ ov->k0, v3 = 0x7465646279746573ULL ^ ov->k1;
    unsigned char buf[256 + 4];
    memcpy(buf, key, len);
    buf[len]     = (unsigned char)(vout & 0xffu);
    buf[len + 1] = (unsigned char)((vout >> 8) & 0xffu);
    buf[len + 2] = (unsigned char)((vout >> 16) & 0xffu);
    buf[len + 3] = (unsigned char)((vout >> 24) & 0xffu);
    size_t n = len + 4, i = 0;
    for (; i + 8 <= n; i += 8) {
        uint64_t m = load64le(buf + i);
        v3 ^= m;
        SIPROUND;
        v0 ^= m;
    }
    uint64_t b = ((uint64_t)n) << 56;
    for (size_t j = 0; i + j < n; j++) b |= ((uint64_t)buf[i + j]) << (8 * j);
    v3 ^= b;
    SIPROUND;
    v0 ^= b;
    v2 ^= 0xff;
    SIPROUND; SIPROUND; SIPROUND;
    return v0 ^ v1 ^ v2 ^ v3;
}

/* --- Coin & spent entry accessors ------------------------------------------- */

typedef struct {
    const unsigned char *key;
    const unsigned char *spk;
    uint64_t output_id;
    uint64_t value;
    uint32_t gen;
    uint32_t vout;
    uint32_t height;
    uint32_t spk_len;
    uint8_t  coinbase;
    uint8_t  key_len;
    uint8_t  id_only;
} coin_view_t;

static inline int coin_key_eq_reader(const overlay_t *ov, uint32_t h,
                                     const unsigned char *key, size_t len, uint32_t vout) {
    uint32_t cls = HANDLE_CLS(h);
    uint32_t idx = HANDLE_IDX(h);
    if (cls == CLS_ID) {
        if (len != 32) return 0;
        const coin_id_t *e = slab_get_elem_reader(&ov->id_pool, idx);
        return e->vout == vout && memcmp(e->key, key, 32) == 0;
    } else if (cls == CLS_SMALL) {
        if (len != 32) return 0;
        const coin_small_t *e = slab_get_elem_reader(&ov->small_pool, idx);
        return e->vout == vout && memcmp(e->key, key, 32) == 0;
    } else if (cls == CLS_MED) {
        if (len != 32) return 0;
        const coin_med_t *e = slab_get_elem_reader(&ov->med_pool, idx);
        return e->vout == vout && memcmp(e->key, key, 32) == 0;
    } else {
        const coin_heap_t *e = heap_pool_get_reader(&ov->heap_coins, idx);
        return e->vout == vout && e->key_len == len && memcmp(e->data, key, len) == 0;
    }
}

static inline int coin_is_id_only_reader(const overlay_t *ov, uint32_t h) {
    uint32_t cls = HANDLE_CLS(h);
    if (cls == CLS_ID) return 1;
    if (cls == CLS_HEAP) {
        const coin_heap_t *e = heap_pool_get_reader(&ov->heap_coins, HANDLE_IDX(h));
        return e->id_only != 0;
    }
    return 0;
}

static inline uint64_t coin_output_id_reader(const overlay_t *ov, uint32_t h) {
    uint32_t cls = HANDLE_CLS(h);
    uint32_t idx = HANDLE_IDX(h);
    if (cls == CLS_ID) {
        const coin_id_t *e = slab_get_elem_reader(&ov->id_pool, idx);
        return e->output_id;
    } else if (cls == CLS_SMALL) {
        const coin_small_t *e = slab_get_elem_reader(&ov->small_pool, idx);
        return e->output_id;
    } else if (cls == CLS_MED) {
        const coin_med_t *e = slab_get_elem_reader(&ov->med_pool, idx);
        return e->output_id;
    } else {
        const coin_heap_t *e = heap_pool_get_reader(&ov->heap_coins, idx);
        return e->output_id;
    }
}

static inline void coin_view_reader(const overlay_t *ov, uint32_t h, coin_view_t *v) {
    uint32_t cls = HANDLE_CLS(h);
    uint32_t idx = HANDLE_IDX(h);
    if (cls == CLS_ID) {
        const coin_id_t *e = slab_get_elem_reader(&ov->id_pool, idx);
        v->key = e->key; v->key_len = 32;
        v->spk = NULL; v->spk_len = 0;
        v->output_id = e->output_id; v->value = 0;
        v->gen = e->gen; v->vout = e->vout;
        v->height = 0; v->coinbase = 0; v->id_only = 1;
    } else if (cls == CLS_SMALL) {
        const coin_small_t *e = slab_get_elem_reader(&ov->small_pool, idx);
        v->key = e->key; v->key_len = 32;
        v->spk = e->spk; v->spk_len = e->spk_len;
        v->output_id = e->output_id; v->value = e->value;
        v->gen = e->gen; v->vout = e->vout;
        v->height = e->height; v->coinbase = e->coinbase; v->id_only = 0;
    } else if (cls == CLS_MED) {
        const coin_med_t *e = slab_get_elem_reader(&ov->med_pool, idx);
        v->key = e->key; v->key_len = 32;
        v->spk = e->spk; v->spk_len = e->spk_len;
        v->output_id = e->output_id; v->value = e->value;
        v->gen = e->gen; v->vout = e->vout;
        v->height = e->height; v->coinbase = e->coinbase; v->id_only = 0;
    } else {
        const coin_heap_t *e = heap_pool_get_reader(&ov->heap_coins, idx);
        v->key = e->data; v->key_len = e->key_len;
        v->spk = e->data + e->key_len; v->spk_len = e->spk_len;
        v->output_id = e->output_id; v->value = e->value;
        v->gen = e->gen; v->vout = e->vout;
        v->height = e->height; v->coinbase = e->coinbase; v->id_only = e->id_only;
    }
}

static inline int spent_key_eq_reader(const overlay_t *ov, uint32_t h,
                                      const unsigned char *key, size_t len, uint32_t vout) {
    uint32_t cls = HANDLE_CLS(h);
    uint32_t idx = HANDLE_IDX(h);
    if (cls == SPENT_CLS_32) {
        if (len != 32) return 0;
        const spent_32_t *e = slab_get_elem_reader(&ov->spent32_pool, idx);
        return e->vout == vout && memcmp(e->key, key, 32) == 0;
    } else {
        const spent_var_t *e = heap_pool_get_reader(&ov->spent_var, idx);
        return e->vout == vout && e->key_len == len && memcmp(e->key, key, len) == 0;
    }
}

static inline uint32_t spent_get_gen_writer(overlay_t *ov, uint32_t h) {
    uint32_t cls = HANDLE_CLS(h);
    uint32_t idx = HANDLE_IDX(h);
    if (cls == SPENT_CLS_32) {
        return ((spent_32_t *)slab_get_elem_writer(&ov->spent32_pool, idx))->gen;
    } else {
        return ((spent_var_t *)heap_pool_get_writer(&ov->spent_var, idx))->gen;
    }
}

static inline void spent_bump_gen_writer(overlay_t *ov, uint32_t h, uint32_t gen) {
    uint32_t cls = HANDLE_CLS(h);
    uint32_t idx = HANDLE_IDX(h);
    if (cls == SPENT_CLS_32) {
        spent_32_t *e = slab_get_elem_writer(&ov->spent32_pool, idx);
        if (gen > e->gen) e->gen = gen;
    } else {
        spent_var_t *e = heap_pool_get_writer(&ov->spent_var, idx);
        if (gen > e->gen) e->gen = gen;
    }
}

/* Writer-side FIFO link accessors (only called under write_lock). */
static inline void coin_get_fifo(overlay_t *ov, uint32_t h, uint32_t **prev_p, uint32_t **next_p) {
    uint32_t cls = HANDLE_CLS(h);
    uint32_t idx = HANDLE_IDX(h);
    if (cls == CLS_ID) {
        coin_id_t *e = slab_get_elem_writer(&ov->id_pool, idx);
        *prev_p = &e->fifo_prev; *next_p = &e->fifo_next;
    } else if (cls == CLS_SMALL) {
        coin_small_t *e = slab_get_elem_writer(&ov->small_pool, idx);
        *prev_p = &e->fifo_prev; *next_p = &e->fifo_next;
    } else if (cls == CLS_MED) {
        coin_med_t *e = slab_get_elem_writer(&ov->med_pool, idx);
        *prev_p = &e->fifo_prev; *next_p = &e->fifo_next;
    } else {
        coin_heap_t *e = heap_pool_get_writer(&ov->heap_coins, idx);
        *prev_p = &e->fifo_prev; *next_p = &e->fifo_next;
    }
}

static void fifo_append(overlay_t *ov, uint32_t h) {
    uint32_t *prev_p, *next_p;
    coin_get_fifo(ov, h, &prev_p, &next_p);
    *prev_p = ov->fifo_tail;
    *next_p = HANDLE_NONE;
    if (ov->fifo_tail != HANDLE_NONE) {
        uint32_t *tp, *tn;
        coin_get_fifo(ov, ov->fifo_tail, &tp, &tn);
        *tn = h;
    } else {
        ov->fifo_head = h;
    }
    ov->fifo_tail = h;
}

static void fifo_unlink(overlay_t *ov, uint32_t h) {
    uint32_t *prev_p, *next_p;
    coin_get_fifo(ov, h, &prev_p, &next_p);
    uint32_t prev = *prev_p;
    uint32_t next = *next_p;
    if (prev != HANDLE_NONE) {
        uint32_t *pp, *pn;
        coin_get_fifo(ov, prev, &pp, &pn);
        *pn = next;
    } else {
        ov->fifo_head = next;
    }
    if (next != HANDLE_NONE) {
        uint32_t *np, *nn;
        coin_get_fifo(ov, next, &np, &nn);
        (void)nn;
        *np = prev;
    } else {
        ov->fifo_tail = prev;
    }
    *prev_p = HANDLE_NONE;
    *next_p = HANDLE_NONE;
}

static size_t coin_free_handle(overlay_t *ov, uint32_t h) {
    uint32_t cls = HANDLE_CLS(h);
    uint32_t idx = HANDLE_IDX(h);
    if (cls == CLS_ID) {
        slab_free(&ov->id_pool, idx);
        return sizeof(coin_id_t);
    } else if (cls == CLS_SMALL) {
        slab_free(&ov->small_pool, idx);
        return sizeof(coin_small_t);
    } else if (cls == CLS_MED) {
        slab_free(&ov->med_pool, idx);
        return sizeof(coin_med_t);
    } else {
        coin_heap_t *e = heap_pool_get_writer(&ov->heap_coins, idx);
        size_t sz = heap_coin_alloc_size(e);
        heap_pool_free(&ov->heap_coins, idx, sz);
        return sz;
    }
}

static size_t spent_free_handle(overlay_t *ov, uint32_t h) {
    uint32_t cls = HANDLE_CLS(h);
    uint32_t idx = HANDLE_IDX(h);
    if (cls == SPENT_CLS_32) {
        slab_free(&ov->spent32_pool, idx);
        return sizeof(spent_32_t);
    } else {
        spent_var_t *e = heap_pool_get_writer(&ov->spent_var, idx);
        size_t sz = spent_var_alloc_size(e);
        heap_pool_free(&ov->spent_var, idx, sz);
        return sz;
    }
}

/* --- Open-addressing hash table ops (per shard) ----------------------------- */

static void table_init(table_t *t) {
    t->slots = NULL;
    t->cap = 0;
    t->size = t->tombs = 0;
}

static long table_find_coin(const overlay_t *ov, const table_t *t, uint32_t h32,
                            const unsigned char *key, size_t len, uint32_t vout) {
    if (t->cap == 0) return -1;
    size_t mask = t->cap - 1, i = h32 & mask;
    for (;;) {
        uint32_t h = t->slots[i].handle;
        if (h == HANDLE_EMPTY) return -1;
        if (h != HANDLE_TOMB && t->slots[i].h32 == h32 &&
            coin_key_eq_reader(ov, h, key, len, vout))
            return (long)i;
        i = (i + 1) & mask;
    }
}

static long table_find_spent(const overlay_t *ov, const table_t *t, uint32_t h32,
                             const unsigned char *key, size_t len, uint32_t vout) {
    if (t->cap == 0) return -1;
    size_t mask = t->cap - 1, i = h32 & mask;
    for (;;) {
        uint32_t h = t->slots[i].handle;
        if (h == HANDLE_EMPTY) return -1;
        if (h != HANDLE_TOMB && t->slots[i].h32 == h32 &&
            spent_key_eq_reader(ov, h, key, len, vout))
            return (long)i;
        i = (i + 1) & mask;
    }
}

static int table_resize(overlay_t *ov, table_t *t, size_t cap) {
    slot_t *s = calloc(cap, sizeof(slot_t));
    if (!s) return 0;
    size_t mask = cap - 1;
    for (size_t i = 0; i < t->cap; i++) {
        uint32_t h = t->slots[i].handle;
        if (handle_live(h)) {
            size_t j = t->slots[i].h32 & mask;
            while (s[j].handle != HANDLE_EMPTY) j = (j + 1) & mask;
            s[j] = t->slots[i];
        }
    }
    size_t old_bytes = t->cap * sizeof(slot_t);
    size_t new_bytes = cap * sizeof(slot_t);
    free(t->slots);
    t->slots = s;
    t->cap = cap;
    t->tombs = 0;
    size_t cur = atomic_load_explicit(&ov->slot_bytes, memory_order_relaxed);
    atomic_store_explicit(&ov->slot_bytes, cur - old_bytes + new_bytes, memory_order_relaxed);
    return 1;
}

static void table_drop_slots(overlay_t *ov, table_t *t) {
    if (t->slots) {
        size_t old_bytes = t->cap * sizeof(slot_t);
        free(t->slots);
        size_t cur = atomic_load_explicit(&ov->slot_bytes, memory_order_relaxed);
        atomic_store_explicit(&ov->slot_bytes, cur - old_bytes, memory_order_relaxed);
    }
    table_init(t);
}

static int table_reserve(overlay_t *ov, table_t *t) {
    if (t->cap == 0) return table_resize(ov, t, SHARD_MIN_CAP);
    if (t->cap > SIZE_MAX / 10) return 0;
    if ((t->size + t->tombs + 1) * 10 <= t->cap * 7) return 1;
    size_t cap;
    if ((t->size + 1) * 10 > t->cap * 6) {
        if (t->cap > SIZE_MAX / 2 / sizeof(slot_t)) return 0;
        cap = t->cap * 2;
    } else if (t->cap > SHARD_MIN_CAP && (t->size + 1) * 10 < t->cap * 3) {
        cap = t->cap / 2;
    } else {
        cap = t->cap;
    }
    return table_resize(ov, t, cap);
}

static uint32_t table_unlink_slot(table_t *t, size_t i) {
    uint32_t h = t->slots[i].handle;
    t->size--;
    if (t->slots[(i + 1) & (t->cap - 1)].handle == HANDLE_EMPTY) {
        t->slots[i].handle = HANDLE_EMPTY;
    } else {
        t->slots[i].handle = HANDLE_TOMB;
        t->tombs++;
    }
    return h;
}

static void table_insert_new(table_t *t, uint32_t h32, uint32_t handle) {
    size_t mask = t->cap - 1, j = h32 & mask;
    while (handle_live(t->slots[j].handle)) j = (j + 1) & mask;
    if (t->slots[j].handle == HANDLE_TOMB) t->tombs--;
    t->slots[j].h32 = h32;
    t->slots[j].handle = handle;
    t->size++;
}

static inline void add_entry_bytes(overlay_t *ov, size_t delta) {
    size_t cur = atomic_load_explicit(&ov->entry_bytes, memory_order_relaxed);
    atomic_store_explicit(&ov->entry_bytes, cur + delta, memory_order_relaxed);
}

static inline void sub_entry_bytes(overlay_t *ov, size_t delta) {
    size_t cur = atomic_load_explicit(&ov->entry_bytes, memory_order_relaxed);
    atomic_store_explicit(&ov->entry_bytes, cur - delta, memory_order_relaxed);
}

static inline size_t overlay_total_bytes(const overlay_t *ov) {
    return atomic_load_explicit(&ov->slot_bytes, memory_order_relaxed) +
           atomic_load_explicit(&ov->entry_bytes, memory_order_relaxed);
}

/* --- Packed records --------------------------------------------------------- */

static inline uint32_t be32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static inline uint64_t be64(const unsigned char *p) {
    return ((uint64_t)be32(p) << 32) | be32(p + 4);
}

typedef struct {
    const unsigned char *key;
    size_t len;
    uint32_t vout;
} op_t;

static int next_op(const ErlNifBinary *b, size_t *off, op_t *op) {
    if (b->size - *off < 1) return 0;
    size_t len = b->data[*off];
    if (b->size - *off < 1 + len + 4) return 0;
    op->key = b->data + *off + 1;
    op->len = len;
    op->vout = be32(b->data + *off + 1 + len);
    *off += 1 + len + 4;
    return 1;
}

static int valid_ops(const ErlNifBinary *b) {
    size_t off = 0;
    op_t op;
    while (off < b->size)
        if (!next_op(b, &off, &op)) return 0;
    return 1;
}

typedef struct {
    op_t op;
    uint64_t output_id, value;
    uint32_t height, spk_len;
    uint8_t coinbase;
    const unsigned char *spk;
} coin_rec_t;

static int next_coin(const ErlNifBinary *b, size_t *off, coin_rec_t *c) {
    if (!next_op(b, off, &c->op)) return 0;
    if (b->size - *off < 8 + 8 + 4 + 1 + 4) return 0;
    const unsigned char *p = b->data + *off;
    c->output_id = be64(p);
    c->value = be64(p + 8);
    c->height = be32(p + 16);
    c->coinbase = p[20];
    c->spk_len = be32(p + 21);
    *off += 25;
    if (b->size - *off < c->spk_len) return 0;
    c->spk = b->data + *off;
    *off += c->spk_len;
    return 1;
}

static int valid_coins(const ErlNifBinary *b) {
    size_t off = 0;
    coin_rec_t c;
    while (off < b->size)
        if (!next_coin(b, &off, &c)) return 0;
    return 1;
}

typedef struct {
    op_t op;
    uint64_t output_id;
} id_coin_rec_t;

static int next_id_coin(const ErlNifBinary *b, size_t *off, id_coin_rec_t *c) {
    if (!next_op(b, off, &c->op)) return 0;
    if (b->size - *off < 8) return 0;
    c->output_id = be64(b->data + *off);
    *off += 8;
    return 1;
}

static int valid_id_coins(const ErlNifBinary *b) {
    size_t off = 0;
    id_coin_rec_t c;
    while (off < b->size)
        if (!next_id_coin(b, &off, &c)) return 0;
    return 1;
}

static int alloc_id_coin_handle(overlay_t *ov, uint32_t gen, const id_coin_rec_t *c,
                                uint32_t *out_handle, size_t *out_bytes) {
    if (c->op.len == 32) {
        uint32_t idx;
        void *ptr;
        if (!slab_alloc(&ov->id_pool, &idx, &ptr)) return 0;
        coin_id_t *e = ptr;
        e->output_id = c->output_id;
        e->gen = gen;
        e->vout = c->op.vout;
        e->fifo_prev = HANDLE_NONE;
        e->fifo_next = HANDLE_NONE;
        memcpy(e->key, c->op.key, 32);
        *out_handle = MAKE_HANDLE(CLS_ID, idx);
        *out_bytes = sizeof(coin_id_t);
        return 1;
    }
    coin_heap_t *e = malloc(sizeof(coin_heap_t) + c->op.len);
    if (!e) return 0;
    e->output_id = c->output_id;
    e->value = 0;
    e->gen = gen;
    e->vout = c->op.vout;
    e->height = 0;
    e->fifo_prev = HANDLE_NONE;
    e->fifo_next = HANDLE_NONE;
    e->spk_len = 0;
    e->coinbase = 0;
    e->key_len = (uint8_t)c->op.len;
    e->id_only = 1;
    memcpy(e->data, c->op.key, c->op.len);
    size_t sz = heap_coin_alloc_size(e);
    uint32_t idx;
    if (!heap_pool_put(&ov->heap_coins, e, sz, &idx)) {
        free(e);
        return 0;
    }
    *out_handle = MAKE_HANDLE(CLS_HEAP, idx);
    *out_bytes = sz;
    return 1;
}

static int alloc_coin_handle(overlay_t *ov, uint32_t gen, const coin_rec_t *c,
                             uint32_t *out_handle, size_t *out_bytes) {
    if (c->op.len == 32 && c->spk_len <= SMALL_SPK_MAX) {
        uint32_t idx;
        void *ptr;
        if (!slab_alloc(&ov->small_pool, &idx, &ptr)) return 0;
        coin_small_t *e = ptr;
        e->output_id = c->output_id;
        e->value = c->value;
        e->gen = gen;
        e->vout = c->op.vout;
        e->height = c->height;
        e->fifo_prev = HANDLE_NONE;
        e->fifo_next = HANDLE_NONE;
        e->coinbase = c->coinbase;
        e->spk_len = (uint8_t)c->spk_len;
        memcpy(e->key, c->op.key, 32);
        if (c->spk_len > 0) memcpy(e->spk, c->spk, c->spk_len);
        *out_handle = MAKE_HANDLE(CLS_SMALL, idx);
        *out_bytes = sizeof(coin_small_t);
        return 1;
    }
    if (c->op.len == 32 && c->spk_len <= MED_SPK_MAX) {
        uint32_t idx;
        void *ptr;
        if (!slab_alloc(&ov->med_pool, &idx, &ptr)) return 0;
        coin_med_t *e = ptr;
        e->output_id = c->output_id;
        e->value = c->value;
        e->gen = gen;
        e->vout = c->op.vout;
        e->height = c->height;
        e->fifo_prev = HANDLE_NONE;
        e->fifo_next = HANDLE_NONE;
        e->coinbase = c->coinbase;
        e->spk_len = (uint8_t)c->spk_len;
        memcpy(e->key, c->op.key, 32);
        memcpy(e->spk, c->spk, c->spk_len);
        *out_handle = MAKE_HANDLE(CLS_MED, idx);
        *out_bytes = sizeof(coin_med_t);
        return 1;
    }
    coin_heap_t *e = malloc(sizeof(coin_heap_t) + c->op.len + c->spk_len);
    if (!e) return 0;
    e->output_id = c->output_id;
    e->value = c->value;
    e->gen = gen;
    e->vout = c->op.vout;
    e->height = c->height;
    e->fifo_prev = HANDLE_NONE;
    e->fifo_next = HANDLE_NONE;
    e->spk_len = c->spk_len;
    e->coinbase = c->coinbase;
    e->key_len = (uint8_t)c->op.len;
    e->id_only = 0;
    memcpy(e->data, c->op.key, c->op.len);
    if (c->spk_len > 0) memcpy(e->data + c->op.len, c->spk, c->spk_len);
    size_t sz = heap_coin_alloc_size(e);
    uint32_t idx;
    if (!heap_pool_put(&ov->heap_coins, e, sz, &idx)) {
        free(e);
        return 0;
    }
    *out_handle = MAKE_HANDLE(CLS_HEAP, idx);
    *out_bytes = sz;
    return 1;
}

static int alloc_spent_handle(overlay_t *ov, uint32_t gen, const op_t *op,
                              uint32_t *out_handle, size_t *out_bytes) {
    if (op->len == 32) {
        uint32_t idx;
        void *ptr;
        if (!slab_alloc(&ov->spent32_pool, &idx, &ptr)) return 0;
        spent_32_t *e = ptr;
        e->gen = gen;
        e->vout = op->vout;
        memcpy(e->key, op->key, 32);
        *out_handle = MAKE_HANDLE(SPENT_CLS_32, idx);
        *out_bytes = sizeof(spent_32_t);
        return 1;
    }
    spent_var_t *e = malloc(sizeof(spent_var_t) + op->len);
    if (!e) return 0;
    e->gen = gen;
    e->vout = op->vout;
    e->key_len = (uint8_t)op->len;
    memcpy(e->key, op->key, op->len);
    size_t sz = spent_var_alloc_size(e);
    uint32_t idx;
    if (!heap_pool_put(&ov->spent_var, e, sz, &idx)) {
        free(e);
        return 0;
    }
    *out_handle = MAKE_HANDLE(SPENT_CLS_VAR, idx);
    *out_bytes = sz;
    return 1;
}

/* --- Whole-table clear helpers (caller holds write_lock) -------------------- */

static void clear_spent_locked(overlay_t *ov) {
    for (uint32_t s = 0; s < NUM_SHARDS; s++) enif_rwlock_rwlock(ov->shards[s].lock);
    for (uint32_t s = 0; s < NUM_SHARDS; s++) table_drop_slots(ov, &ov->shards[s].spent);
    size_t spent_bytes = ov->spent32_pool.live_count * sizeof(spent_32_t) + ov->spent_var.live_bytes;
    slab_pool_clear(&ov->spent32_pool);
    heap_pool_clear(&ov->spent_var);
    sub_entry_bytes(ov, spent_bytes);
    atomic_store_explicit(&ov->spent_size, 0, memory_order_relaxed);
    ov->max_spent_gen = 0;
    for (uint32_t s = NUM_SHARDS; s > 0; s--) enif_rwlock_rwunlock(ov->shards[s - 1].lock);
}

static void clear_spent_upto_locked(overlay_t *ov, uint32_t max_gen) {
    if (atomic_load_explicit(&ov->spent_size, memory_order_relaxed) == 0) return;
    if (max_gen >= ov->max_spent_gen) {
        clear_spent_locked(ov);
        return;
    }
    uint32_t new_max = 0;
    for (uint32_t s = 0; s < NUM_SHARDS; s++) {
        shard_t *sh = &ov->shards[s];
        enif_rwlock_rwlock(sh->lock);
        if (sh->spent.cap > 0) {
            for (size_t i = 0; i < sh->spent.cap; i++) {
                uint32_t h = sh->spent.slots[i].handle;
                if (!handle_live(h)) continue;
                uint32_t sg = spent_get_gen_writer(ov, h);
                if (sg <= max_gen) {
                    uint32_t old_h = table_unlink_slot(&sh->spent, i);
                    size_t freed = spent_free_handle(ov, old_h);
                    sub_entry_bytes(ov, freed);
                    size_t ss = atomic_load_explicit(&ov->spent_size, memory_order_relaxed);
                    atomic_store_explicit(&ov->spent_size, ss - 1, memory_order_relaxed);
                } else if (sg > new_max) {
                    new_max = sg;
                }
            }
            if (sh->spent.size == 0) {
                table_drop_slots(ov, &sh->spent);
            }
        }
        enif_rwlock_rwunlock(sh->lock);
    }
    ov->max_spent_gen = new_max;
}

static size_t clear_coins_locked(overlay_t *ov) {
    for (uint32_t s = 0; s < NUM_SHARDS; s++) enif_rwlock_rwlock(ov->shards[s].lock);
    size_t prev_coins = atomic_load_explicit(&ov->coins_size, memory_order_relaxed);
    for (uint32_t s = 0; s < NUM_SHARDS; s++) table_drop_slots(ov, &ov->shards[s].coins);
    size_t coin_bytes = ov->small_pool.live_count * sizeof(coin_small_t) +
                        ov->med_pool.live_count * sizeof(coin_med_t) +
                        ov->id_pool.live_count * sizeof(coin_id_t) +
                        ov->heap_coins.live_bytes;
    slab_pool_clear(&ov->small_pool);
    slab_pool_clear(&ov->med_pool);
    slab_pool_clear(&ov->id_pool);
    heap_pool_clear(&ov->heap_coins);
    sub_entry_bytes(ov, coin_bytes);
    atomic_store_explicit(&ov->coins_size, 0, memory_order_relaxed);
    ov->fifo_head = HANDLE_NONE;
    ov->fifo_tail = HANDLE_NONE;
    ov->last_inserted_gen = 0;
    ov->max_live_gen = 0;
    ov->out_of_order = 0;
    for (uint32_t s = NUM_SHARDS; s > 0; s--) enif_rwlock_rwunlock(ov->shards[s - 1].lock);
    return prev_coins;
}

/* --- NIFs ------------------------------------------------------------------- */

static void overlay_dtor(ErlNifEnv *env, void *obj) {
    (void)env;
    overlay_t *ov = obj;
    for (uint32_t s = 0; s < NUM_SHARDS; s++) {
        free(ov->shards[s].coins.slots);
        free(ov->shards[s].spent.slots);
        if (ov->shards[s].lock) enif_rwlock_destroy(ov->shards[s].lock);
    }
    slab_pool_clear(&ov->small_pool);
    slab_pool_clear(&ov->med_pool);
    slab_pool_clear(&ov->id_pool);
    heap_pool_clear(&ov->heap_coins);
    slab_pool_clear(&ov->spent32_pool);
    heap_pool_clear(&ov->spent_var);
    if (ov->write_lock) enif_mutex_destroy(ov->write_lock);
}

static ERL_NIF_TERM enomem(ErlNifEnv *env) {
    return enif_raise_exception(env, enif_make_atom(env, "enomem"));
}

static int get_ov(ErlNifEnv *env, ERL_NIF_TERM t, overlay_t **ov) {
    return enif_get_resource(env, t, overlay_type, (void **)ov);
}

static ERL_NIF_TERM nif_new(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc; (void)argv;
    overlay_t *ov = enif_alloc_resource(overlay_type, sizeof(overlay_t));
    if (!ov) return enomem(env);
    memset(ov, 0, sizeof(*ov));
    slab_pool_init(&ov->small_pool, sizeof(coin_small_t));
    slab_pool_init(&ov->med_pool, sizeof(coin_med_t));
    slab_pool_init(&ov->id_pool, sizeof(coin_id_t));
    heap_pool_init(&ov->heap_coins);
    slab_pool_init(&ov->spent32_pool, sizeof(spent_32_t));
    heap_pool_init(&ov->spent_var);
    ov->fifo_head = HANDLE_NONE;
    ov->fifo_tail = HANDLE_NONE;
    atomic_init(&ov->coins_size, 0);
    atomic_init(&ov->spent_size, 0);
    atomic_init(&ov->slot_bytes, 0);
    atomic_init(&ov->entry_bytes, 0);

    uint64_t k[2];
    ov->write_lock = enif_mutex_create("exnode_overlay_w");
    int ok = (ov->write_lock != NULL) && fill_random(k, sizeof(k));
    for (uint32_t s = 0; ok && s < NUM_SHARDS; s++) {
        table_init(&ov->shards[s].coins);
        table_init(&ov->shards[s].spent);
        ov->shards[s].lock = enif_rwlock_create("exnode_overlay_s");
        if (!ov->shards[s].lock) ok = 0;
    }
    if (!ok) {
        enif_release_resource(ov);
        return enomem(env);
    }
    ov->k0 = k[0];
    ov->k1 = k[1];
    ERL_NIF_TERM t = enif_make_resource(env, ov);
    enif_release_resource(ov);
    return t;
}

/* apply(ov, gen, spent_ops, coins): Archive's connected block. Spent
 * outpoints leave `coins` and join `spent`; then each created coin leaves
 * `spent` and goes into `coins` under `gen` (replacing an older entry: a
 * BIP30-allowed duplicate). Both binaries are checked first, so a malformed
 * one changes nothing. Returns {:ok, spent_us, created_us, spent_n}. */
static ERL_NIF_TERM nif_apply(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    overlay_t *ov;
    unsigned int gen;
    ErlNifBinary mask, coins;
    if (!get_ov(env, argv[0], &ov) || !enif_get_uint(env, argv[1], &gen) ||
        !enif_inspect_binary(env, argv[2], &mask) || !enif_inspect_binary(env, argv[3], &coins) ||
        !valid_ops(&mask) || !valid_coins(&coins))
        return enif_make_badarg(env);

    int ok = 1;
    uint64_t spent_n = 0;
    enif_mutex_lock(ov->write_lock);

    ErlNifTime t0 = enif_monotonic_time(ERL_NIF_USEC);
    size_t off = 0;
    op_t op;
    while (ok && off < mask.size) {
        next_op(&mask, &off, &op);
        spent_n++;
        uint64_t h = hash_op(ov, op.key, op.len, op.vout);
        uint32_t s = (uint32_t)(h >> SHARD_SHIFT);
        uint32_t h32 = (uint32_t)h;
        shard_t *sh = &ov->shards[s];
        enif_rwlock_rwlock(sh->lock);
        long ci = table_find_coin(ov, &sh->coins, h32, op.key, op.len, op.vout);
        if (ci >= 0) {
            uint32_t old_h = table_unlink_slot(&sh->coins, (size_t)ci);
            fifo_unlink(ov, old_h);
            size_t freed = coin_free_handle(ov, old_h);
            sub_entry_bytes(ov, freed);
            size_t cs = atomic_load_explicit(&ov->coins_size, memory_order_relaxed);
            atomic_store_explicit(&ov->coins_size, cs - 1, memory_order_relaxed);
        }
        long si = table_find_spent(ov, &sh->spent, h32, op.key, op.len, op.vout);
        if (si >= 0) {
            spent_bump_gen_writer(ov, sh->spent.slots[si].handle, gen);
            if (gen > ov->max_spent_gen) ov->max_spent_gen = gen;
        } else {
            if (!table_reserve(ov, &sh->spent)) {
                ok = 0;
            } else {
                uint32_t shandle;
                size_t sbytes;
                if (!alloc_spent_handle(ov, gen, &op, &shandle, &sbytes)) {
                    ok = 0;
                } else {
                    table_insert_new(&sh->spent, h32, shandle);
                    add_entry_bytes(ov, sbytes);
                    size_t ss = atomic_load_explicit(&ov->spent_size, memory_order_relaxed);
                    atomic_store_explicit(&ov->spent_size, ss + 1, memory_order_relaxed);
                    if (gen > ov->max_spent_gen) ov->max_spent_gen = gen;
                }
            }
        }
        enif_rwlock_rwunlock(sh->lock);
    }

    ErlNifTime t1 = enif_monotonic_time(ERL_NIF_USEC);
    off = 0;
    coin_rec_t c;
    if (ok && coins.size > 0) {
        size_t cur_coins = atomic_load_explicit(&ov->coins_size, memory_order_relaxed);
        if (cur_coins == 0) {
            ov->last_inserted_gen = gen;
            ov->max_live_gen = gen;
            ov->out_of_order = 0;
        } else {
            if (gen < ov->last_inserted_gen) ov->out_of_order = 1;
            ov->last_inserted_gen = gen;
            if (gen > ov->max_live_gen) ov->max_live_gen = gen;
        }
    }
    while (ok && off < coins.size) {
        next_coin(&coins, &off, &c);
        uint64_t h = hash_op(ov, c.op.key, c.op.len, c.op.vout);
        uint32_t s = (uint32_t)(h >> SHARD_SHIFT);
        uint32_t h32 = (uint32_t)h;
        shard_t *sh = &ov->shards[s];
        enif_rwlock_rwlock(sh->lock);
        long si = table_find_spent(ov, &sh->spent, h32, c.op.key, c.op.len, c.op.vout);
        if (si >= 0) {
            uint32_t old_sh = table_unlink_slot(&sh->spent, (size_t)si);
            size_t freed = spent_free_handle(ov, old_sh);
            sub_entry_bytes(ov, freed);
            size_t ss = atomic_load_explicit(&ov->spent_size, memory_order_relaxed);
            atomic_store_explicit(&ov->spent_size, ss - 1, memory_order_relaxed);
        }
        long ci = table_find_coin(ov, &sh->coins, h32, c.op.key, c.op.len, c.op.vout);
        uint32_t new_h;
        size_t new_bytes;
        if (ci >= 0) {
            if (!alloc_coin_handle(ov, gen, &c, &new_h, &new_bytes)) {
                ok = 0;
            } else {
                uint32_t old_h = sh->coins.slots[ci].handle;
                sh->coins.slots[ci].handle = new_h;
                fifo_unlink(ov, old_h);
                size_t old_bytes = coin_free_handle(ov, old_h);
                fifo_append(ov, new_h);
                sub_entry_bytes(ov, old_bytes);
                add_entry_bytes(ov, new_bytes);
            }
        } else {
            if (!table_reserve(ov, &sh->coins)) {
                ok = 0;
            } else if (!alloc_coin_handle(ov, gen, &c, &new_h, &new_bytes)) {
                ok = 0;
            } else {
                table_insert_new(&sh->coins, h32, new_h);
                fifo_append(ov, new_h);
                add_entry_bytes(ov, new_bytes);
                size_t cs = atomic_load_explicit(&ov->coins_size, memory_order_relaxed);
                atomic_store_explicit(&ov->coins_size, cs + 1, memory_order_relaxed);
            }
        }
        enif_rwlock_rwunlock(sh->lock);
    }
    ErlNifTime t2 = enif_monotonic_time(ERL_NIF_USEC);

    if (atomic_load_explicit(&ov->coins_size, memory_order_relaxed) == 0) {
        ov->out_of_order = 0;
        ov->last_inserted_gen = 0;
        ov->max_live_gen = 0;
    }

    enif_mutex_unlock(ov->write_lock);
    if (!ok) return enomem(env);
    return enif_make_tuple4(env, atom_ok,
                            enif_make_int64(env, t1 - t0),
                            enif_make_int64(env, t2 - t1),
                            enif_make_uint64(env, spent_n));
}

/* Shard-grouped batch item for apply_ids_nif: takes each shard rwlock once
 * per phase (spent, then created) instead of once per outpoint. */
typedef struct {
    op_t op;
    uint64_t output_id;
    uint32_t h32;
    int32_t next;
} apply_id_item_t;

#define APPLY_STACK_CAP 512u

/* apply_ids(ov, gen, spent_ops, id_coins): compact milestone-mode apply.
 * Stores 56-byte CLS_ID entries (txid + vout + output_id only; no value or
 * script_pubkey) and groups shard locks to cut rwlock traffic by ~300x.
 * Full-coin lookups (`lookup`, `try_lookup`, `lookup_many`, `filter_unknown`)
 * treat CLS_ID entries as :unknown so fallback to :full is 100% fail-safe. */
static ERL_NIF_TERM nif_apply_ids(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    overlay_t *ov;
    unsigned int gen;
    ErlNifBinary mask, coins;
    if (!get_ov(env, argv[0], &ov) || !enif_get_uint(env, argv[1], &gen) ||
        !enif_inspect_binary(env, argv[2], &mask) || !enif_inspect_binary(env, argv[3], &coins) ||
        !valid_ops(&mask) || !valid_id_coins(&coins))
        return enif_make_badarg(env);

    /* Phase A: parse & bucket spent ops before taking write_lock. */
    apply_id_item_t sp_stack[APPLY_STACK_CAP];
    apply_id_item_t *sp_items = sp_stack;
    size_t sp_cap = APPLY_STACK_CAP, sp_len = 0;
    int32_t sp_heads[NUM_SHARDS], sp_tails[NUM_SHARDS];
    for (uint32_t s = 0; s < NUM_SHARDS; s++) sp_heads[s] = sp_tails[s] = -1;

    size_t off = 0;
    op_t op;
    while (off < mask.size) {
        next_op(&mask, &off, &op);
        if (sp_len == sp_cap) {
            size_t ncap = sp_cap * 2;
            apply_id_item_t *nb = (sp_items == sp_stack)
                                      ? malloc(ncap * sizeof(apply_id_item_t))
                                      : realloc(sp_items, ncap * sizeof(apply_id_item_t));
            if (!nb) {
                if (sp_items != sp_stack) free(sp_items);
                return enomem(env);
            }
            if (sp_items == sp_stack) memcpy(nb, sp_stack, sp_len * sizeof(apply_id_item_t));
            sp_items = nb;
            sp_cap = ncap;
        }
        uint64_t h = hash_op(ov, op.key, op.len, op.vout);
        uint32_t s = (uint32_t)(h >> SHARD_SHIFT);
        int32_t idx = (int32_t)sp_len++;
        sp_items[idx].op = op;
        sp_items[idx].output_id = 0;
        sp_items[idx].h32 = (uint32_t)h;
        sp_items[idx].next = -1;
        if (sp_tails[s] >= 0) sp_items[sp_tails[s]].next = idx;
        else sp_heads[s] = idx;
        sp_tails[s] = idx;
    }

    /* Phase B: parse & bucket created id_coins before taking write_lock. */
    apply_id_item_t cr_stack[APPLY_STACK_CAP];
    apply_id_item_t *cr_items = cr_stack;
    size_t cr_cap = APPLY_STACK_CAP, cr_len = 0;
    int32_t cr_heads[NUM_SHARDS], cr_tails[NUM_SHARDS];
    for (uint32_t s = 0; s < NUM_SHARDS; s++) cr_heads[s] = cr_tails[s] = -1;

    off = 0;
    id_coin_rec_t ic;
    while (off < coins.size) {
        next_id_coin(&coins, &off, &ic);
        if (cr_len == cr_cap) {
            size_t ncap = cr_cap * 2;
            apply_id_item_t *nb = (cr_items == cr_stack)
                                      ? malloc(ncap * sizeof(apply_id_item_t))
                                      : realloc(cr_items, ncap * sizeof(apply_id_item_t));
            if (!nb) {
                if (sp_items != sp_stack) free(sp_items);
                if (cr_items != cr_stack) free(cr_items);
                return enomem(env);
            }
            if (cr_items == cr_stack) memcpy(nb, cr_stack, cr_len * sizeof(apply_id_item_t));
            cr_items = nb;
            cr_cap = ncap;
        }
        uint64_t h = hash_op(ov, ic.op.key, ic.op.len, ic.op.vout);
        uint32_t s = (uint32_t)(h >> SHARD_SHIFT);
        int32_t idx = (int32_t)cr_len++;
        cr_items[idx].op = ic.op;
        cr_items[idx].output_id = ic.output_id;
        cr_items[idx].h32 = (uint32_t)h;
        cr_items[idx].next = -1;
        if (cr_tails[s] >= 0) cr_items[cr_tails[s]].next = idx;
        else cr_heads[s] = idx;
        cr_tails[s] = idx;
    }

    int ok = 1;
    uint64_t spent_n = (uint64_t)sp_len;
    enif_mutex_lock(ov->write_lock);

    ErlNifTime t0 = enif_monotonic_time(ERL_NIF_USEC);
    for (uint32_t s = 0; ok && s < NUM_SHARDS; s++) {
        int32_t cur = sp_heads[s];
        if (cur < 0) continue;
        shard_t *sh = &ov->shards[s];
        enif_rwlock_rwlock(sh->lock);
        while (ok && cur >= 0) {
            apply_id_item_t *it = &sp_items[cur];
            long ci = table_find_coin(ov, &sh->coins, it->h32, it->op.key, it->op.len, it->op.vout);
            if (ci >= 0) {
                uint32_t old_h = table_unlink_slot(&sh->coins, (size_t)ci);
                fifo_unlink(ov, old_h);
                size_t freed = coin_free_handle(ov, old_h);
                sub_entry_bytes(ov, freed);
                size_t cs = atomic_load_explicit(&ov->coins_size, memory_order_relaxed);
                atomic_store_explicit(&ov->coins_size, cs - 1, memory_order_relaxed);
            }
            long si = table_find_spent(ov, &sh->spent, it->h32, it->op.key, it->op.len, it->op.vout);
            if (si >= 0) {
                spent_bump_gen_writer(ov, sh->spent.slots[si].handle, gen);
                if (gen > ov->max_spent_gen) ov->max_spent_gen = gen;
            } else {
                if (!table_reserve(ov, &sh->spent)) {
                    ok = 0;
                } else {
                    uint32_t shandle;
                    size_t sbytes;
                    if (!alloc_spent_handle(ov, gen, &it->op, &shandle, &sbytes)) {
                        ok = 0;
                    } else {
                        table_insert_new(&sh->spent, it->h32, shandle);
                        add_entry_bytes(ov, sbytes);
                        size_t ss = atomic_load_explicit(&ov->spent_size, memory_order_relaxed);
                        atomic_store_explicit(&ov->spent_size, ss + 1, memory_order_relaxed);
                        if (gen > ov->max_spent_gen) ov->max_spent_gen = gen;
                    }
                }
            }
            cur = it->next;
        }
        enif_rwlock_rwunlock(sh->lock);
    }

    ErlNifTime t1 = enif_monotonic_time(ERL_NIF_USEC);
    if (ok && cr_len > 0) {
        size_t cur_coins = atomic_load_explicit(&ov->coins_size, memory_order_relaxed);
        if (cur_coins == 0) {
            ov->last_inserted_gen = gen;
            ov->max_live_gen = gen;
            ov->out_of_order = 0;
        } else {
            if (gen < ov->last_inserted_gen) ov->out_of_order = 1;
            ov->last_inserted_gen = gen;
            if (gen > ov->max_live_gen) ov->max_live_gen = gen;
        }
    }

    for (uint32_t s = 0; ok && s < NUM_SHARDS; s++) {
        int32_t cur = cr_heads[s];
        if (cur < 0) continue;
        shard_t *sh = &ov->shards[s];
        enif_rwlock_rwlock(sh->lock);
        while (ok && cur >= 0) {
            apply_id_item_t *it = &cr_items[cur];
            long si = table_find_spent(ov, &sh->spent, it->h32, it->op.key, it->op.len, it->op.vout);
            if (si >= 0) {
                uint32_t old_sh = table_unlink_slot(&sh->spent, (size_t)si);
                size_t freed = spent_free_handle(ov, old_sh);
                sub_entry_bytes(ov, freed);
                size_t ss = atomic_load_explicit(&ov->spent_size, memory_order_relaxed);
                atomic_store_explicit(&ov->spent_size, ss - 1, memory_order_relaxed);
            }
            id_coin_rec_t rec = { .op = it->op, .output_id = it->output_id };
            long ci = table_find_coin(ov, &sh->coins, it->h32, it->op.key, it->op.len, it->op.vout);
            uint32_t new_h;
            size_t new_bytes;
            if (ci >= 0) {
                if (!alloc_id_coin_handle(ov, gen, &rec, &new_h, &new_bytes)) {
                    ok = 0;
                } else {
                    uint32_t old_h = sh->coins.slots[ci].handle;
                    sh->coins.slots[ci].handle = new_h;
                    fifo_unlink(ov, old_h);
                    size_t old_bytes = coin_free_handle(ov, old_h);
                    fifo_append(ov, new_h);
                    sub_entry_bytes(ov, old_bytes);
                    add_entry_bytes(ov, new_bytes);
                }
            } else {
                if (!table_reserve(ov, &sh->coins)) {
                    ok = 0;
                } else if (!alloc_id_coin_handle(ov, gen, &rec, &new_h, &new_bytes)) {
                    ok = 0;
                } else {
                    table_insert_new(&sh->coins, it->h32, new_h);
                    fifo_append(ov, new_h);
                    add_entry_bytes(ov, new_bytes);
                    size_t cs = atomic_load_explicit(&ov->coins_size, memory_order_relaxed);
                    atomic_store_explicit(&ov->coins_size, cs + 1, memory_order_relaxed);
                }
            }
            cur = it->next;
        }
        enif_rwlock_rwunlock(sh->lock);
    }
    ErlNifTime t2 = enif_monotonic_time(ERL_NIF_USEC);

    if (atomic_load_explicit(&ov->coins_size, memory_order_relaxed) == 0) {
        ov->out_of_order = 0;
        ov->last_inserted_gen = 0;
        ov->max_live_gen = 0;
    }

    enif_mutex_unlock(ov->write_lock);
    if (sp_items != sp_stack) free(sp_items);
    if (cr_items != cr_stack) free(cr_items);
    if (!ok) return enomem(env);
    return enif_make_tuple4(env, atom_ok,
                            enif_make_int64(env, t1 - t0),
                            enif_make_int64(env, t2 - t1),
                            enif_make_uint64(env, spent_n));
}

static int get_op_args(ErlNifEnv *env, const ERL_NIF_TERM argv[], overlay_t **ov, ErlNifBinary *key,
                       unsigned int *vout) {
    return get_ov(env, argv[0], ov) && enif_inspect_binary(env, argv[1], key) && key->size <= 255 &&
           enif_get_uint(env, argv[2], vout);
}

static ERL_NIF_TERM make_coin_tuple(ErlNifEnv *env, const coin_view_t *v) {
    ERL_NIF_TERM spk;
    unsigned char *p = enif_make_new_binary(env, v->spk_len, &spk);
    if (!p) return enomem(env);
    if (v->spk_len > 0) memcpy(p, v->spk, v->spk_len);
    ERL_NIF_TERM keys[5] = {k_output_id, k_value, k_script_pubkey, k_height, k_coinbase};
    ERL_NIF_TERM vals[5] = {
        enif_make_uint64(env, v->output_id),
        enif_make_uint64(env, v->value),
        spk,
        enif_make_uint(env, v->height),
        v->coinbase ? atom_true : atom_false
    };
    ERL_NIF_TERM map;
    enif_make_map_from_arrays(env, keys, vals, 5, &map);
    return enif_make_tuple2(env, atom_ok, map);
}

static ERL_NIF_TERM lookup_shard_locked(ErlNifEnv *env, const overlay_t *ov, const shard_t *sh,
                                        uint32_t h32, const unsigned char *key, size_t len,
                                        uint32_t vout) {
    long i = table_find_coin(ov, &sh->coins, h32, key, len, vout);
    if (i >= 0) {
        uint32_t handle = sh->coins.slots[i].handle;
        if (coin_is_id_only_reader(ov, handle)) return atom_unknown;
        coin_view_t v;
        coin_view_reader(ov, handle, &v);
        return make_coin_tuple(env, &v);
    }
    if (table_find_spent(ov, &sh->spent, h32, key, len, vout) >= 0) return atom_spent;
    return atom_unknown;
}

static ERL_NIF_TERM nif_lookup(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    overlay_t *ov;
    ErlNifBinary key;
    unsigned int vout;
    if (!get_op_args(env, argv, &ov, &key, &vout)) return enif_make_badarg(env);
    uint64_t h = hash_op(ov, key.data, key.size, vout);
    shard_t *sh = &ov->shards[h >> SHARD_SHIFT];
    enif_rwlock_rlock(sh->lock);
    ERL_NIF_TERM res = lookup_shard_locked(env, ov, sh, (uint32_t)h, key.data, key.size, vout);
    enif_rwlock_runlock(sh->lock);
    return res;
}

static ERL_NIF_TERM nif_try_lookup(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    overlay_t *ov;
    ErlNifBinary key;
    unsigned int vout;
    if (!get_op_args(env, argv, &ov, &key, &vout)) return enif_make_badarg(env);
    uint64_t h = hash_op(ov, key.data, key.size, vout);
    shard_t *sh = &ov->shards[h >> SHARD_SHIFT];
    if (enif_rwlock_tryrlock(sh->lock) != 0) return atom_busy;
    ERL_NIF_TERM res = lookup_shard_locked(env, ov, sh, (uint32_t)h, key.data, key.size, vout);
    enif_rwlock_runlock(sh->lock);
    return res;
}

static ERL_NIF_TERM nif_member(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    overlay_t *ov;
    ErlNifBinary key;
    unsigned int vout;
    if (!get_op_args(env, argv, &ov, &key, &vout)) return enif_make_badarg(env);
    uint64_t h = hash_op(ov, key.data, key.size, vout);
    shard_t *sh = &ov->shards[h >> SHARD_SHIFT];
    if (enif_rwlock_tryrlock(sh->lock) != 0) return atom_false;
    uint32_t h32 = (uint32_t)h;
    long ci = table_find_coin(ov, &sh->coins, h32, key.data, key.size, vout);
    int found = (ci >= 0 && !coin_is_id_only_reader(ov, sh->coins.slots[ci].handle)) ||
                table_find_spent(ov, &sh->spent, h32, key.data, key.size, vout) >= 0;
    enif_rwlock_runlock(sh->lock);
    return found ? atom_true : atom_false;
}

static ERL_NIF_TERM nif_gen_of(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    overlay_t *ov;
    ErlNifBinary key;
    unsigned int vout;
    if (!get_op_args(env, argv, &ov, &key, &vout)) return enif_make_badarg(env);
    uint64_t h = hash_op(ov, key.data, key.size, vout);
    shard_t *sh = &ov->shards[h >> SHARD_SHIFT];
    enif_rwlock_rlock(sh->lock);
    long i = table_find_coin(ov, &sh->coins, (uint32_t)h, key.data, key.size, vout);
    ERL_NIF_TERM r;
    if (i >= 0) {
        coin_view_t v;
        coin_view_reader(ov, sh->coins.slots[i].handle, &v);
        r = enif_make_uint(env, v.gen);
    } else {
        r = atom_nil;
    }
    enif_rwlock_runlock(sh->lock);
    return r;
}

/* --- Batched shard-grouped lookup & filter NIFs ----------------------------- */

#define BATCH_STACK_CAP 512u

typedef struct {
    ERL_NIF_TERM term;
    const unsigned char *key;
    uint32_t vout;
    uint32_t h32;
    int32_t  next; /* next index in same shard bucket, or -1 */
    uint8_t  key_len;
    uint8_t  status; /* 0 = unknown, 1 = coin/found, 2 = spent */
} batch_item_t;

static int parse_op_list(ErlNifEnv *env, const overlay_t *ov, ERL_NIF_TERM list,
                         batch_item_t *stack_buf, batch_item_t **out_items,
                         size_t *out_len, int32_t heads[NUM_SHARDS]) {
    unsigned int len = 0;
    if (!enif_get_list_length(env, list, &len)) return -1;
    for (uint32_t s = 0; s < NUM_SHARDS; s++) heads[s] = -1;
    if (len == 0) {
        *out_items = stack_buf;
        *out_len = 0;
        return 1;
    }
    batch_item_t *items = (len <= BATCH_STACK_CAP)
                              ? stack_buf
                              : malloc((size_t)len * sizeof(batch_item_t));
    if (!items) return 0;

    ERL_NIF_TERM cur = list, head, tail;
    size_t idx = 0;
    while (enif_get_list_cell(env, cur, &head, &tail)) {
        int arity;
        const ERL_NIF_TERM *elems;
        ErlNifBinary key;
        unsigned int vout;
        if (!enif_get_tuple(env, head, &arity, &elems) || arity != 2 ||
            !enif_inspect_binary(env, elems[0], &key) || key.size > 255 ||
            !enif_get_uint(env, elems[1], &vout)) {
            if (items != stack_buf) free(items);
            return -1;
        }
        uint64_t h = hash_op(ov, key.data, key.size, vout);
        uint32_t s = (uint32_t)(h >> SHARD_SHIFT);
        items[idx].term = head;
        items[idx].key = key.data;
        items[idx].key_len = (uint8_t)key.size;
        items[idx].vout = vout;
        items[idx].h32 = (uint32_t)h;
        items[idx].status = 0;
        items[idx].next = heads[s];
        heads[s] = (int32_t)idx;
        idx++;
        cur = tail;
    }
    *out_items = items;
    *out_len = idx;
    return 1;
}

/* filter_unknown(ov, [{txid, vout}, ...]) -> [{txid, vout}, ...]
 * Non-blocking advisory filter for prefetch workers: groups ops by shard and
 * takes each non-empty shard's tryrlock at most once per call. Busy shards
 * leave their ops as unknown (identical to member_nif returning false). */
static ERL_NIF_TERM nif_filter_unknown(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    overlay_t *ov;
    if (!get_ov(env, argv[0], &ov)) return enif_make_badarg(env);

    batch_item_t stack_buf[BATCH_STACK_CAP];
    batch_item_t *items = NULL;
    size_t len = 0;
    int32_t heads[NUM_SHARDS];
    int rc = parse_op_list(env, ov, argv[1], stack_buf, &items, &len, heads);
    if (rc < 0) return enif_make_badarg(env);
    if (rc == 0) return enomem(env);
    if (len == 0) return enif_make_list(env, 0);

    uint32_t start = items[0].h32 & (NUM_SHARDS - 1u);
    for (uint32_t k = 0; k < NUM_SHARDS; k++) {
        uint32_t s = (start + k) & (NUM_SHARDS - 1u);
        int32_t cur = heads[s];
        if (cur < 0) continue;
        shard_t *sh = &ov->shards[s];
        if (enif_rwlock_tryrlock(sh->lock) != 0) continue;
        while (cur >= 0) {
            batch_item_t *it = &items[cur];
            long ci = table_find_coin(ov, &sh->coins, it->h32, it->key, it->key_len, it->vout);
            if ((ci >= 0 && !coin_is_id_only_reader(ov, sh->coins.slots[ci].handle)) ||
                table_find_spent(ov, &sh->spent, it->h32, it->key, it->key_len, it->vout) >= 0) {
                it->status = 1;
            }
            cur = it->next;
        }
        enif_rwlock_runlock(sh->lock);
    }

    ERL_NIF_TERM unknown = enif_make_list(env, 0);
    for (size_t i = len; i > 0; i--) {
        if (items[i - 1].status == 0) {
            unknown = enif_make_list_cell(env, items[i - 1].term, unknown);
        }
    }
    if (items != stack_buf) free(items);
    return unknown;
}

/* filter_unknown_ids(ov, [{txid, vout}, ...]) -> [{txid, vout}, ...]
 * Non-blocking advisory filter for milestone prefetch workers: treats both full
 * coins and compact CLS_ID entries (plus uncommitted spent) as answerable. */
static ERL_NIF_TERM nif_filter_unknown_ids(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    overlay_t *ov;
    if (!get_ov(env, argv[0], &ov)) return enif_make_badarg(env);

    batch_item_t stack_buf[BATCH_STACK_CAP];
    batch_item_t *items = NULL;
    size_t len = 0;
    int32_t heads[NUM_SHARDS];
    int rc = parse_op_list(env, ov, argv[1], stack_buf, &items, &len, heads);
    if (rc < 0) return enif_make_badarg(env);
    if (rc == 0) return enomem(env);
    if (len == 0) return enif_make_list(env, 0);

    uint32_t start = items[0].h32 & (NUM_SHARDS - 1u);
    for (uint32_t k = 0; k < NUM_SHARDS; k++) {
        uint32_t s = (start + k) & (NUM_SHARDS - 1u);
        int32_t cur = heads[s];
        if (cur < 0) continue;
        shard_t *sh = &ov->shards[s];
        if (enif_rwlock_tryrlock(sh->lock) != 0) continue;
        while (cur >= 0) {
            batch_item_t *it = &items[cur];
            if (table_find_coin(ov, &sh->coins, it->h32, it->key, it->key_len, it->vout) >= 0 ||
                table_find_spent(ov, &sh->spent, it->h32, it->key, it->key_len, it->vout) >= 0) {
                it->status = 1;
            }
            cur = it->next;
        }
        enif_rwlock_runlock(sh->lock);
    }

    ERL_NIF_TERM unknown = enif_make_list(env, 0);
    for (size_t i = len; i > 0; i--) {
        if (items[i - 1].status == 0) {
            unknown = enif_make_list_cell(env, items[i - 1].term, unknown);
        }
    }
    if (items != stack_buf) free(items);
    return unknown;
}

/* lookup_many(ov, [{txid, vout}, ...]) -> {%{op => {:ok, coin}}, [spent_op], [unknown_op]}
 * Batched blocking lookup for the archive owner (resolve_many): groups ops by
 * shard and takes each non-empty shard's rlock at most once per call. */
static ERL_NIF_TERM nif_lookup_many(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    overlay_t *ov;
    if (!get_ov(env, argv[0], &ov)) return enif_make_badarg(env);

    batch_item_t stack_buf[BATCH_STACK_CAP];
    batch_item_t *items = NULL;
    size_t len = 0;
    int32_t heads[NUM_SHARDS];
    int rc = parse_op_list(env, ov, argv[1], stack_buf, &items, &len, heads);
    if (rc < 0) return enif_make_badarg(env);
    if (rc == 0) return enomem(env);
    if (len == 0) {
        ERL_NIF_TERM empty_map = enif_make_new_map(env);
        ERL_NIF_TERM empty_list = enif_make_list(env, 0);
        return enif_make_tuple3(env, empty_map, empty_list, empty_list);
    }

    ERL_NIF_TERM stack_keys[BATCH_STACK_CAP];
    ERL_NIF_TERM stack_vals[BATCH_STACK_CAP];
    ERL_NIF_TERM *map_keys = (len <= BATCH_STACK_CAP)
                                 ? stack_keys
                                 : malloc(len * sizeof(ERL_NIF_TERM));
    ERL_NIF_TERM *map_vals = (len <= BATCH_STACK_CAP)
                                 ? stack_vals
                                 : malloc(len * sizeof(ERL_NIF_TERM));
    if (!map_keys || !map_vals) {
        if (map_keys && map_keys != stack_keys) free(map_keys);
        if (map_vals && map_vals != stack_vals) free(map_vals);
        if (items != stack_buf) free(items);
        return enomem(env);
    }

    size_t n_coins = 0;
    int oom = 0;
    for (uint32_t s = 0; !oom && s < NUM_SHARDS; s++) {
        int32_t cur = heads[s];
        if (cur < 0) continue;
        shard_t *sh = &ov->shards[s];
        enif_rwlock_rlock(sh->lock);
        while (cur >= 0) {
            batch_item_t *it = &items[cur];
            long ci = table_find_coin(ov, &sh->coins, it->h32, it->key, it->key_len, it->vout);
            if (ci >= 0) {
                uint32_t handle = sh->coins.slots[ci].handle;
                if (!coin_is_id_only_reader(ov, handle)) {
                    coin_view_t v;
                    coin_view_reader(ov, handle, &v);
                    ERL_NIF_TERM spk;
                    unsigned char *p = enif_make_new_binary(env, v.spk_len, &spk);
                    if (!p) {
                        oom = 1;
                        break;
                    }
                    if (v.spk_len > 0) memcpy(p, v.spk, v.spk_len);
                    ERL_NIF_TERM keys[5] = {k_output_id, k_value, k_script_pubkey, k_height, k_coinbase};
                    ERL_NIF_TERM vals[5] = {
                        enif_make_uint64(env, v.output_id),
                        enif_make_uint64(env, v.value),
                        spk,
                        enif_make_uint(env, v.height),
                        v.coinbase ? atom_true : atom_false
                    };
                    ERL_NIF_TERM cmap;
                    enif_make_map_from_arrays(env, keys, vals, 5, &cmap);
                    map_keys[n_coins] = it->term;
                    map_vals[n_coins] = enif_make_tuple2(env, atom_ok, cmap);
                    n_coins++;
                    it->status = 1;
                }
            } else if (table_find_spent(ov, &sh->spent, it->h32, it->key, it->key_len, it->vout) >= 0) {
                it->status = 2;
            }
            cur = it->next;
        }
        enif_rwlock_runlock(sh->lock);
    }

    if (oom) {
        if (map_keys != stack_keys) free(map_keys);
        if (map_vals != stack_vals) free(map_vals);
        if (items != stack_buf) free(items);
        return enomem(env);
    }

    ERL_NIF_TERM coins_map;
    if (!enif_make_map_from_arrays(env, map_keys, map_vals, n_coins, &coins_map)) {
        /* Fallback when caller passed duplicate outpoints. */
        coins_map = enif_make_new_map(env);
        for (size_t i = 0; i < n_coins; i++) {
            enif_make_map_put(env, coins_map, map_keys[i], map_vals[i], &coins_map);
        }
    }

    ERL_NIF_TERM spent_list = enif_make_list(env, 0);
    ERL_NIF_TERM unknown_list = enif_make_list(env, 0);
    for (size_t i = len; i > 0; i--) {
        if (items[i - 1].status == 2) {
            spent_list = enif_make_list_cell(env, items[i - 1].term, spent_list);
        } else if (items[i - 1].status == 0) {
            unknown_list = enif_make_list_cell(env, items[i - 1].term, unknown_list);
        }
    }

    if (map_keys != stack_keys) free(map_keys);
    if (map_vals != stack_vals) free(map_vals);
    if (items != stack_buf) free(items);
    return enif_make_tuple3(env, coins_map, spent_list, unknown_list);
}

/* lookup_ids_many(ov, [{txid, vout}, ...]) -> {%{op => output_id}, [spent_op], [unknown_op]}
 * Batched ID-only lookup for milestone state reconstruction: handles raw
 * (un-deduped) op lists, accepts all coin classes including CLS_ID, and returns
 * plain uint64 output_ids with zero script_pubkey or coin-map allocations. */
static ERL_NIF_TERM nif_lookup_ids_many(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    overlay_t *ov;
    if (!get_ov(env, argv[0], &ov)) return enif_make_badarg(env);

    batch_item_t stack_buf[BATCH_STACK_CAP];
    batch_item_t *items = NULL;
    size_t len = 0;
    int32_t heads[NUM_SHARDS];
    int rc = parse_op_list(env, ov, argv[1], stack_buf, &items, &len, heads);
    if (rc < 0) return enif_make_badarg(env);
    if (rc == 0) return enomem(env);
    if (len == 0) {
        ERL_NIF_TERM empty_map = enif_make_new_map(env);
        ERL_NIF_TERM empty_list = enif_make_list(env, 0);
        return enif_make_tuple3(env, empty_map, empty_list, empty_list);
    }

    ERL_NIF_TERM stack_keys[BATCH_STACK_CAP];
    ERL_NIF_TERM stack_vals[BATCH_STACK_CAP];
    ERL_NIF_TERM *map_keys = (len <= BATCH_STACK_CAP)
                                 ? stack_keys
                                 : malloc(len * sizeof(ERL_NIF_TERM));
    ERL_NIF_TERM *map_vals = (len <= BATCH_STACK_CAP)
                                 ? stack_vals
                                 : malloc(len * sizeof(ERL_NIF_TERM));
    if (!map_keys || !map_vals) {
        if (map_keys && map_keys != stack_keys) free(map_keys);
        if (map_vals && map_vals != stack_vals) free(map_vals);
        if (items != stack_buf) free(items);
        return enomem(env);
    }

    size_t n_coins = 0;
    for (uint32_t s = 0; s < NUM_SHARDS; s++) {
        int32_t cur = heads[s];
        if (cur < 0) continue;
        shard_t *sh = &ov->shards[s];
        enif_rwlock_rlock(sh->lock);
        while (cur >= 0) {
            batch_item_t *it = &items[cur];
            long ci = table_find_coin(ov, &sh->coins, it->h32, it->key, it->key_len, it->vout);
            if (ci >= 0) {
                uint64_t out_id = coin_output_id_reader(ov, sh->coins.slots[ci].handle);
                map_keys[n_coins] = it->term;
                map_vals[n_coins] = enif_make_uint64(env, out_id);
                n_coins++;
                it->status = 1;
            } else if (table_find_spent(ov, &sh->spent, it->h32, it->key, it->key_len, it->vout) >= 0) {
                it->status = 2;
            }
            cur = it->next;
        }
        enif_rwlock_runlock(sh->lock);
    }

    ERL_NIF_TERM ids_map;
    if (!enif_make_map_from_arrays(env, map_keys, map_vals, n_coins, &ids_map)) {
        /* Fallback when caller passed duplicate outpoints. */
        ids_map = enif_make_new_map(env);
        for (size_t i = 0; i < n_coins; i++) {
            enif_make_map_put(env, ids_map, map_keys[i], map_vals[i], &ids_map);
        }
    }

    ERL_NIF_TERM spent_list = enif_make_list(env, 0);
    ERL_NIF_TERM unknown_list = enif_make_list(env, 0);
    for (size_t i = len; i > 0; i--) {
        if (items[i - 1].status == 2) {
            spent_list = enif_make_list_cell(env, items[i - 1].term, spent_list);
        } else if (items[i - 1].status == 0) {
            unknown_list = enif_make_list_cell(env, items[i - 1].term, unknown_list);
        }
    }

    if (map_keys != stack_keys) free(map_keys);
    if (map_vals != stack_vals) free(map_vals);
    if (items != stack_buf) free(items);
    return enif_make_tuple3(env, ids_map, spent_list, unknown_list);
}

/* evict_to_budget(ov, flushed, max_bytes): evicts oldest committed live coins
 * (`gen <= flushed`) in FIFO order until overlay_total_bytes <= max_bytes.
 * Returns {evicted_count, cleared_all?}. */
static ERL_NIF_TERM nif_evict_to_budget(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    overlay_t *ov;
    ErlNifSInt64 flushed_i64;
    ErlNifUInt64 max_bytes;
    if (!get_ov(env, argv[0], &ov) ||
        !enif_get_int64(env, argv[1], &flushed_i64) ||
        !enif_get_uint64(env, argv[2], &max_bytes))
        return enif_make_badarg(env);

    if (flushed_i64 < 0) {
        return enif_make_tuple2(env, enif_make_uint64(env, 0), atom_false);
    }
    uint32_t flushed = (uint32_t)flushed_i64;

    enif_mutex_lock(ov->write_lock);

    size_t cur_coins = atomic_load_explicit(&ov->coins_size, memory_order_relaxed);
    if (cur_coins == 0) {
        if (overlay_total_bytes(ov) > max_bytes) clear_coins_locked(ov);
        enif_mutex_unlock(ov->write_lock);
        return enif_make_tuple2(env, enif_make_uint64(env, 0), atom_false);
    }

    /* Fast path: budget 0 and every live coin is committed -> bulk clear. */
    if (max_bytes == 0 && ov->max_live_gen <= flushed) {
        size_t evicted = clear_coins_locked(ov);
        enif_mutex_unlock(ov->write_lock);
        return enif_make_tuple2(env, enif_make_uint64(env, evicted), atom_true);
    }

    uint64_t evicted = 0;
    uint32_t cur = ov->fifo_head;
    while (cur != HANDLE_NONE && overlay_total_bytes(ov) > max_bytes) {
        coin_view_t v;
        coin_view_reader(ov, cur, &v);
        uint32_t *pp, *np;
        coin_get_fifo(ov, cur, &pp, &np);
        uint32_t next = *np;

        if (v.gen > flushed) {
            if (!ov->out_of_order) break;
            cur = next;
            continue;
        }

        uint64_t h = hash_op(ov, v.key, v.key_len, v.vout);
        shard_t *sh = &ov->shards[h >> SHARD_SHIFT];
        uint32_t h32 = (uint32_t)h;
        enif_rwlock_rwlock(sh->lock);
        long i = table_find_coin(ov, &sh->coins, h32, v.key, v.key_len, v.vout);
        if (i >= 0 && sh->coins.slots[i].handle == cur) {
            table_unlink_slot(&sh->coins, (size_t)i);
            fifo_unlink(ov, cur);
            size_t freed = coin_free_handle(ov, cur);
            sub_entry_bytes(ov, freed);
            size_t cs = atomic_load_explicit(&ov->coins_size, memory_order_relaxed);
            atomic_store_explicit(&ov->coins_size, cs - 1, memory_order_relaxed);
            if (sh->coins.size == 0) {
                table_drop_slots(ov, &sh->coins);
            } else if (sh->coins.cap > SHARD_MIN_CAP && sh->coins.size * 4 < sh->coins.cap) {
                (void)table_resize(ov, &sh->coins, sh->coins.cap / 2);
            }
            evicted++;
        }
        enif_rwlock_rwunlock(sh->lock);
        cur = next;
    }

    /* Reclaim oversized or tombstone-heavy shard slot tables left behind by
     * heavy spending or eviction so RAM tracks live coins tightly. */
    for (uint32_t s = 0; s < NUM_SHARDS; s++) {
        shard_t *sh = &ov->shards[s];
        if (sh->coins.cap == 0) continue;
        if (sh->coins.size == 0) {
            enif_rwlock_rwlock(sh->lock);
            if (sh->coins.size == 0) table_drop_slots(ov, &sh->coins);
            enif_rwlock_rwunlock(sh->lock);
        } else if (sh->coins.cap > SHARD_MIN_CAP && sh->coins.size * 4 < sh->coins.cap) {
            size_t target = SHARD_MIN_CAP;
            while (target < sh->coins.size * 2 && target < sh->coins.cap) target *= 2;
            if (target < sh->coins.cap) {
                enif_rwlock_rwlock(sh->lock);
                (void)table_resize(ov, &sh->coins, target);
                enif_rwlock_rwunlock(sh->lock);
            }
        } else if (sh->coins.tombs > sh->coins.size &&
                   (sh->coins.size + sh->coins.tombs) * 10 > sh->coins.cap * 6) {
            enif_rwlock_rwlock(sh->lock);
            (void)table_resize(ov, &sh->coins, sh->coins.cap);
            enif_rwlock_rwunlock(sh->lock);
        }
    }

    if (atomic_load_explicit(&ov->coins_size, memory_order_relaxed) == 0) {
        ov->out_of_order = 0;
        ov->last_inserted_gen = 0;
        ov->max_live_gen = 0;
    }

    enif_mutex_unlock(ov->write_lock);
    return enif_make_tuple2(env, enif_make_uint64(env, evicted), atom_false);
}

/* drop(ov, ops): drops matching coin entries regardless of gen (used by tests). */
static ERL_NIF_TERM nif_drop(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    overlay_t *ov;
    ErlNifBinary ops;
    if (!get_ov(env, argv[0], &ov) ||
        !enif_inspect_binary(env, argv[1], &ops) || !valid_ops(&ops))
        return enif_make_badarg(env);

    size_t off = 0, n = 0;
    op_t op;
    enif_mutex_lock(ov->write_lock);
    while (off < ops.size) {
        next_op(&ops, &off, &op);
        uint64_t h = hash_op(ov, op.key, op.len, op.vout);
        shard_t *sh = &ov->shards[h >> SHARD_SHIFT];
        uint32_t h32 = (uint32_t)h;
        enif_rwlock_rwlock(sh->lock);
        long i = table_find_coin(ov, &sh->coins, h32, op.key, op.len, op.vout);
        if (i >= 0) {
            uint32_t old_h = table_unlink_slot(&sh->coins, (size_t)i);
            fifo_unlink(ov, old_h);
            size_t freed = coin_free_handle(ov, old_h);
            sub_entry_bytes(ov, freed);
            size_t cs = atomic_load_explicit(&ov->coins_size, memory_order_relaxed);
            atomic_store_explicit(&ov->coins_size, cs - 1, memory_order_relaxed);
            if (sh->coins.size == 0) {
                table_drop_slots(ov, &sh->coins);
            } else if (sh->coins.cap > SHARD_MIN_CAP && sh->coins.size * 4 < sh->coins.cap) {
                (void)table_resize(ov, &sh->coins, sh->coins.cap / 2);
            }
            n++;
        }
        enif_rwlock_rwunlock(sh->lock);
    }

    if (atomic_load_explicit(&ov->coins_size, memory_order_relaxed) == 0) {
        ov->out_of_order = 0;
        ov->last_inserted_gen = 0;
        ov->max_live_gen = 0;
    }
    enif_mutex_unlock(ov->write_lock);
    return enif_make_uint64(env, n);
}

/* clear_spent_upto(ov, max_gen): clears uncommitted spent mask entries with
 * gen <= max_gen (O(1) bulk wipe when max_gen >= max_spent_gen; selective
 * per-shard reclaim when a pipelined batch N+1 already holds newer entries). */
static ERL_NIF_TERM nif_clear_spent_upto(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    overlay_t *ov;
    ErlNifSInt64 max_gen_i64;
    if (!get_ov(env, argv[0], &ov) || !enif_get_int64(env, argv[1], &max_gen_i64))
        return enif_make_badarg(env);
    if (max_gen_i64 < 0) return atom_ok;
    enif_mutex_lock(ov->write_lock);
    clear_spent_upto_locked(ov, (uint32_t)max_gen_i64);
    enif_mutex_unlock(ov->write_lock);
    return atom_ok;
}

/* clear(ov, which): :spent, or :all. */
static ERL_NIF_TERM nif_clear(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    overlay_t *ov;
    if (!get_ov(env, argv[0], &ov)) return enif_make_badarg(env);
    int all = enif_is_identical(argv[1], enif_make_atom(env, "all"));
    if (!all && !enif_is_identical(argv[1], atom_spent)) return enif_make_badarg(env);
    enif_mutex_lock(ov->write_lock);
    clear_spent_locked(ov);
    if (all) clear_coins_locked(ov);
    enif_mutex_unlock(ov->write_lock);
    return atom_ok;
}

/* info(ov): {coins, spent, bytes}; lock-free relaxed atomic read. */
static ERL_NIF_TERM nif_info(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    overlay_t *ov;
    if (!get_ov(env, argv[0], &ov)) return enif_make_badarg(env);
    size_t cs = atomic_load_explicit(&ov->coins_size, memory_order_relaxed);
    size_t ss = atomic_load_explicit(&ov->spent_size, memory_order_relaxed);
    size_t bytes = overlay_total_bytes(ov);
    return enif_make_tuple3(env,
                            enif_make_uint64(env, cs),
                            enif_make_uint64(env, ss),
                            enif_make_uint64(env, bytes));
}

static int load(ErlNifEnv *env, void **priv, ERL_NIF_TERM info) {
    (void)priv; (void)info;
    overlay_type = enif_open_resource_type(env, NULL, "exnode_overlay", overlay_dtor, ERL_NIF_RT_CREATE, NULL);
    if (!overlay_type) return 1;
    atom_ok = enif_make_atom(env, "ok");
    atom_spent = enif_make_atom(env, "spent");
    atom_unknown = enif_make_atom(env, "unknown");
    atom_busy = enif_make_atom(env, "busy");
    atom_true = enif_make_atom(env, "true");
    atom_false = enif_make_atom(env, "false");
    atom_nil = enif_make_atom(env, "nil");
    k_output_id = enif_make_atom(env, "output_id");
    k_value = enif_make_atom(env, "value");
    k_script_pubkey = enif_make_atom(env, "script_pubkey");
    k_height = enif_make_atom(env, "height");
    k_coinbase = enif_make_atom(env, "coinbase");
    return 0;
}

static ErlNifFunc funcs[] = {
    {"new_nif", 0, nif_new, 0},
    {"apply_nif", 4, nif_apply, ERL_NIF_DIRTY_JOB_CPU_BOUND},
    {"apply_ids_nif", 4, nif_apply_ids, ERL_NIF_DIRTY_JOB_CPU_BOUND},
    {"lookup_nif", 3, nif_lookup, 0},
    {"try_lookup_nif", 3, nif_try_lookup, 0},
    {"member_nif", 3, nif_member, 0},
    {"filter_unknown_nif", 2, nif_filter_unknown, 0},
    {"filter_unknown_ids_nif", 2, nif_filter_unknown_ids, 0},
    {"lookup_many_nif", 2, nif_lookup_many, 0},
    {"lookup_ids_many_nif", 2, nif_lookup_ids_many, 0},
    {"gen_of_nif", 3, nif_gen_of, 0},
    {"evict_to_budget_nif", 3, nif_evict_to_budget, ERL_NIF_DIRTY_JOB_CPU_BOUND},
    {"drop_nif", 2, nif_drop, ERL_NIF_DIRTY_JOB_CPU_BOUND},
    {"clear_spent_upto_nif", 2, nif_clear_spent_upto, ERL_NIF_DIRTY_JOB_CPU_BOUND},
    {"clear_nif", 2, nif_clear, ERL_NIF_DIRTY_JOB_CPU_BOUND},
    {"info_nif", 1, nif_info, 0},
};

ERL_NIF_INIT(Elixir.Exnode.Archive.Overlay, funcs, load, NULL, NULL, NULL)
