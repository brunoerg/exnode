/*
 * native/bulk_ibd_nif/bulk_ibd_nif.c
 *
 * Native C11 engine for Exnode.BulkIBD (Track 2 / Path B two-phase parallel
 * bulk milestone ingestion):
 *
 *   1. spool_open_nif(dir, num_buckets):
 *        Opens a buffered partitioned spool writer (`tx_XX.bin` + `in_XX.bin`)
 *        with `num_buckets` power-of-2 buckets (1..256), partitioned by the top
 *        bits of `txid[0]` / `prev_txid[0]` so every bucket covers a strictly
 *        non-overlapping lexicographical key range.
 *
 *   2. spool_append_block_nif(writer, block_id, base_out, base_in, compact_txs):
 *        Parses a pre-encoded `compact_txs` binary in C and scatters 64-byte
 *        `tx_spool_rec_t` and 56-byte `in_spool_rec_t` records into buffered
 *        per-bucket files (64 KiB write buffers per file).
 *
 *   3. spool_close_nif(writer):
 *        Flushes all buffers and closes all spool fds.
 *
 *   4. join_bucket_nif(tx_path, in_path, out_txindex_path,
 *                      spends_dir, undo_dir,
 *                      total_outputs, num_spend_ranges,
 *                      total_blocks, num_undo_buckets):
 *        Phase 2 per-bucket worker (parallel across all CPU cores):
 *        - Loads `tx_path`, sorts by (txid, block_id, tx_pos), emits strictly
 *          key-ordered `:txindex` stream (`<<txid::32, vlen::32, val::vlen>>`),
 *          and records any BIP30 duplicate txids.
 *        - Builds a 65,536-entry prefix index on `txid[1..2]` for O(1)-bracketed
 *          binary search, joins every record in `in_path`, checks `vout < n_out`
 *          and intra-block ordering `(block_id, tx_pos)`, and scatters resolved
 *          24-byte spend records into per-range spend files and per-block-range
 *          undo files.
 *
 *   5. sort_spends_range_nif(in_paths, out_sorted_path):
 *        Merges and sorts a contiguous `output_id` range bucket in RAM, checks
 *        for ANY duplicate `output_id` (global double-spend detection), and
 *        emits exact 20-byte big-endian `<<output_id::64, block_id::32, in_id::64>>`
 *        records ready for RocksDB SstFileWriter.
 *
 *   6. sort_undo_bucket_nif(in_paths, out_undo_path):
 *        Merges and sorts a block-range undo bucket by `(block_id, in_id)` and
 *        emits `<<block_id::32, count::32, output_id_0::64, ...>>` frames.
 */

#include <erl_nif.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sst_writer.h"

#define MAX_BUCKETS     256u
#define SPOOL_BUF_BYTES (64u * 1024u)

typedef struct {
    uint8_t  txid[32];
    uint32_t block_id;
    uint32_t tx_pos;
    uint64_t base_out;
    uint32_t n_out;
    uint32_t _pad;
    uint64_t base_in;
} tx_spool_rec_t; /* 64 bytes */

typedef struct {
    uint8_t  prev_txid[32];
    uint32_t prev_vout;
    uint32_t spend_block_id;
    uint32_t spend_tx_pos;
    uint32_t _pad;
    uint64_t spend_in_id;
} in_spool_rec_t; /* 56 bytes */

typedef struct {
    uint64_t output_id;
    uint64_t in_id;
    uint32_t block_id;
    uint32_t _pad;
} spend_rec_t; /* 24 bytes */

typedef struct {
    int fd;
    size_t len;
    uint8_t *buf;
} buf_file_t;

typedef struct {
    uint32_t num_buckets;
    uint32_t shift;
    int closed;
    buf_file_t tx_files[MAX_BUCKETS];
    buf_file_t in_files[MAX_BUCKETS];
} spool_writer_t;

static ErlNifResourceType *spool_writer_type;
static ErlNifResourceType *sst_writer_type;

static ERL_NIF_TERM atom_ok;
static ERL_NIF_TERM atom_error;
static ERL_NIF_TERM atom_missing_input;
static ERL_NIF_TERM atom_double_spend;
static ERL_NIF_TERM atom_io_error;
static ERL_NIF_TERM atom_oom;
static ERL_NIF_TERM atom_corrupt_spool;

/* --- Endianness helpers ----------------------------------------------------- */

static inline uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static inline void put_be24(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 16);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)v;
}

static inline void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static inline void put_be48(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 40);
    p[1] = (uint8_t)(v >> 32);
    p[2] = (uint8_t)(v >> 24);
    p[3] = (uint8_t)(v >> 16);
    p[4] = (uint8_t)(v >> 8);
    p[5] = (uint8_t)v;
}

static inline void put_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56);
    p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40);
    p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24);
    p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >> 8);
    p[7] = (uint8_t)v;
}

/* --- Low-level buffered POSIX file I/O -------------------------------------- */

static int write_all(int fd, const uint8_t *p, size_t n) {
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return 0;
        }
        p += (size_t)w;
        n -= (size_t)w;
    }
    return 1;
}

static int read_all(int fd, uint8_t *p, size_t n) {
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r < 0) {
            if (errno == EINTR) continue;
            return 0;
        }
        if (r == 0) return 0;
        p += (size_t)r;
        n -= (size_t)r;
    }
    return 1;
}

static int bf_open(buf_file_t *bf, const char *path, size_t cap) {
    bf->fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (bf->fd < 0) return 0;
    bf->buf = malloc(cap);
    if (!bf->buf) {
        close(bf->fd);
        bf->fd = -1;
        return 0;
    }
    bf->len = 0;
    return 1;
}

static int bf_flush(buf_file_t *bf) {
    if (bf->fd < 0 || bf->len == 0) return 1;
    int ok = write_all(bf->fd, bf->buf, bf->len);
    bf->len = 0;
    return ok;
}

static int bf_write(buf_file_t *bf, const void *data, size_t n, size_t cap) {
    if (n > cap) {
        if (!bf_flush(bf)) return 0;
        return write_all(bf->fd, (const uint8_t *)data, n);
    }
    if (bf->len + n > cap) {
        if (!bf_flush(bf)) return 0;
    }
    memcpy(bf->buf + bf->len, data, n);
    bf->len += n;
    return 1;
}

static int bf_close(buf_file_t *bf) {
    int ok = bf_flush(bf);
    if (bf->fd >= 0) {
        if (close(bf->fd) != 0) ok = 0;
        bf->fd = -1;
    }
    free(bf->buf);
    bf->buf = NULL;
    bf->len = 0;
    return ok;
}

static int get_path_cstr(ErlNifEnv *env, ERL_NIF_TERM term, char *out, size_t cap) {
    ErlNifBinary b;
    if (enif_inspect_binary(env, term, &b)) {
        if (b.size + 1 > cap) return 0;
        memcpy(out, b.data, b.size);
        out[b.size] = '\0';
        return 1;
    }
    return enif_get_string(env, term, out, (unsigned)cap, ERL_NIF_LATIN1) > 0;
}

static ERL_NIF_TERM make_err(ErlNifEnv *env, ERL_NIF_TERM reason) {
    return enif_make_tuple2(env, atom_error, reason);
}

/* --- Spool writer resource -------------------------------------------------- */

static void close_writer(spool_writer_t *w) {
    if (w->closed) return;
    w->closed = 1;
    for (uint32_t i = 0; i < w->num_buckets; i++) {
        bf_close(&w->tx_files[i]);
        bf_close(&w->in_files[i]);
    }
}

static void spool_writer_dtor(ErlNifEnv *env, void *obj) {
    (void)env;
    close_writer((spool_writer_t *)obj);
}

static int is_pow2(uint32_t n) {
    return n >= 1u && n <= MAX_BUCKETS && (n & (n - 1u)) == 0;
}

static uint32_t log2_u32(uint32_t n) {
    uint32_t k = 0;
    while ((1u << k) < n) k++;
    return k;
}

/* spool_open_nif(dir, num_buckets) -> {:ok, ref} | {:error, reason} */
static ERL_NIF_TERM nif_spool_open(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    char dir[1024];
    unsigned int num_buckets;
    if (!get_path_cstr(env, argv[0], dir, sizeof(dir)) ||
        !enif_get_uint(env, argv[1], &num_buckets) ||
        !is_pow2(num_buckets))
        return enif_make_badarg(env);

    spool_writer_t *w = enif_alloc_resource(spool_writer_type, sizeof(spool_writer_t));
    if (!w) return make_err(env, atom_oom);
    memset(w, 0, sizeof(*w));
    w->num_buckets = num_buckets;
    w->shift = 8u - log2_u32(num_buckets);
    for (uint32_t i = 0; i < MAX_BUCKETS; i++) {
        w->tx_files[i].fd = -1;
        w->in_files[i].fd = -1;
    }

    char pbuf[1152];
    for (uint32_t i = 0; i < num_buckets; i++) {
        snprintf(pbuf, sizeof(pbuf), "%s/tx_%03u.bin", dir, i);
        if (!bf_open(&w->tx_files[i], pbuf, SPOOL_BUF_BYTES)) {
            close_writer(w);
            enif_release_resource(w);
            return make_err(env, atom_io_error);
        }
        snprintf(pbuf, sizeof(pbuf), "%s/in_%03u.bin", dir, i);
        if (!bf_open(&w->in_files[i], pbuf, SPOOL_BUF_BYTES)) {
            close_writer(w);
            enif_release_resource(w);
            return make_err(env, atom_io_error);
        }
    }

    ERL_NIF_TERM res = enif_make_resource(env, w);
    enif_release_resource(w);
    return enif_make_tuple2(env, atom_ok, res);
}

/* spool_append_block_nif(writer, block_id, base_out, base_in, compact_txs) -> :ok | {:error, reason}
 *
 * `compact_txs` wire format (produced by Archive.pre_encode_block/2):
 *   per tx: <<txid::32, n_in::32, n_out::32, n_unsp::32,
 *             inputs::(n_in * 36), unsp::(n_unsp * 4)>>
 * Coinbase (tx_pos == 0) creates outputs in `tx_spool`, and its inputs are NOT
 * written to `in_spool` (coinbase dummy input is never resolved/spent). */
static ERL_NIF_TERM nif_spool_append_block(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    spool_writer_t *w;
    unsigned int block_id;
    uint64_t base_out, base_in;
    ErlNifBinary compact;

    if (!enif_get_resource(env, argv[0], spool_writer_type, (void **)&w) ||
        w->closed ||
        !enif_get_uint(env, argv[1], &block_id) ||
        !enif_get_uint64(env, argv[2], &base_out) ||
        !enif_get_uint64(env, argv[3], &base_in) ||
        !enif_inspect_binary(env, argv[4], &compact))
        return enif_make_badarg(env);

    size_t off = 0;
    uint32_t tx_pos = 0;
    uint64_t cur_out = base_out;
    uint64_t cur_in = base_in;

    while (off < compact.size) {
        if (compact.size - off < 44u) return enif_make_badarg(env);
        const uint8_t *p = compact.data + off;
        const uint8_t *txid = p;
        uint32_t n_in = be32(p + 32);
        uint32_t n_out = be32(p + 36);
        uint32_t n_unsp = be32(p + 40);
        off += 44u;

        size_t ins_bytes = (size_t)n_in * 36u;
        size_t unsp_bytes = (size_t)n_unsp * 4u;
        if (compact.size - off < ins_bytes + unsp_bytes) return enif_make_badarg(env);
        const uint8_t *ins_ptr = compact.data + off;
        off += ins_bytes + unsp_bytes;

        /* Write tx record to bucket txid[0] >> shift. */
        tx_spool_rec_t tr;
        memcpy(tr.txid, txid, 32);
        tr.block_id = block_id;
        tr.tx_pos = tx_pos;
        tr.base_out = cur_out;
        tr.n_out = n_out;
        tr._pad = 0;
        tr.base_in = cur_in;
        uint32_t tb = txid[0] >> w->shift;
        if (!bf_write(&w->tx_files[tb], &tr, sizeof(tr), SPOOL_BUF_BYTES))
            return make_err(env, atom_io_error);

        /* Non-coinbase inputs go to in_spool bucket prev_txid[0] >> shift. */
        if (tx_pos > 0) {
            for (uint32_t k = 0; k < n_in; k++) {
                const uint8_t *ip = ins_ptr + (size_t)k * 36u;
                in_spool_rec_t ir;
                memcpy(ir.prev_txid, ip, 32);
                ir.prev_vout = be32(ip + 32);
                ir.spend_block_id = block_id;
                ir.spend_tx_pos = tx_pos;
                ir._pad = 0;
                ir.spend_in_id = cur_in + (uint64_t)k;
                uint32_t ib = ir.prev_txid[0] >> w->shift;
                if (!bf_write(&w->in_files[ib], &ir, sizeof(ir), SPOOL_BUF_BYTES))
                    return make_err(env, atom_io_error);
            }
        }

        cur_out += (uint64_t)n_out;
        cur_in += (uint64_t)n_in;
        tx_pos++;
    }

    return atom_ok;
}

/* spool_close_nif(writer) -> :ok | {:error, :io_error} */
static ERL_NIF_TERM nif_spool_close(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    spool_writer_t *w;
    if (!enif_get_resource(env, argv[0], spool_writer_type, (void **)&w))
        return enif_make_badarg(env);
    if (w->closed) return atom_ok;
    w->closed = 1;
    int ok = 1;
    for (uint32_t i = 0; i < w->num_buckets; i++) {
        if (!bf_close(&w->tx_files[i])) ok = 0;
        if (!bf_close(&w->in_files[i])) ok = 0;
    }
    return ok ? atom_ok : make_err(env, atom_io_error);
}

/* --- Phase 2: Bucket join (sort tx_spool, emit :txindex, join in_spool) ----- */

static int cmp_tx_rec(const void *a, const void *b) {
    const tx_spool_rec_t *x = (const tx_spool_rec_t *)a;
    const tx_spool_rec_t *y = (const tx_spool_rec_t *)b;
    int c = memcmp(x->txid, y->txid, 32);
    if (c != 0) return c;
    if (x->block_id != y->block_id) return (x->block_id < y->block_id) ? -1 : 1;
    if (x->tx_pos != y->tx_pos) return (x->tx_pos < y->tx_pos) ? -1 : 1;
    return 0;
}

static int cmp_spend_by_out(const void *a, const void *b) {
    const spend_rec_t *x = (const spend_rec_t *)a;
    const spend_rec_t *y = (const spend_rec_t *)b;
    if (x->output_id != y->output_id) return (x->output_id < y->output_id) ? -1 : 1;
    if (x->block_id != y->block_id) return (x->block_id < y->block_id) ? -1 : 1;
    if (x->in_id != y->in_id) return (x->in_id < y->in_id) ? -1 : 1;
    return 0;
}

static int cmp_spend_by_block(const void *a, const void *b) {
    const spend_rec_t *x = (const spend_rec_t *)a;
    const spend_rec_t *y = (const spend_rec_t *)b;
    if (x->block_id != y->block_id) return (x->block_id < y->block_id) ? -1 : 1;
    if (x->in_id != y->in_id) return (x->in_id < y->in_id) ? -1 : 1;
    return 0;
}

/* Fast MSB 256-way partition + L2-resident qsort for tx_spool_rec_t. */
static void sort_txs_fast(tx_spool_rec_t *txs, size_t n) {
    if (n <= 1) return;
    if (n <= 4096) {
        qsort(txs, n, sizeof(tx_spool_rec_t), cmp_tx_rec);
        return;
    }

    int all_same_b0 = 1;
    uint8_t b0 = txs[0].txid[0];
    for (size_t i = 1; i < n; i++) {
        if (txs[i].txid[0] != b0) {
            all_same_b0 = 0;
            break;
        }
    }
    int byte_idx = all_same_b0 ? 1 : 0;

    tx_spool_rec_t *tmp = malloc(n * sizeof(tx_spool_rec_t));
    if (!tmp) {
        qsort(txs, n, sizeof(tx_spool_rec_t), cmp_tx_rec);
        return;
    }

    size_t counts[256] = {0};
    for (size_t i = 0; i < n; i++) {
        counts[txs[i].txid[byte_idx]]++;
    }
    size_t offsets[256];
    size_t cur = 0;
    for (int b = 0; b < 256; b++) {
        offsets[b] = cur;
        cur += counts[b];
    }
    size_t write_pos[256];
    memcpy(write_pos, offsets, sizeof(offsets));
    for (size_t i = 0; i < n; i++) {
        uint8_t k = txs[i].txid[byte_idx];
        tmp[write_pos[k]++] = txs[i];
    }
    memcpy(txs, tmp, n * sizeof(tx_spool_rec_t));
    free(tmp);

    for (int b = 0; b < 256; b++) {
        if (counts[b] > 1) {
            qsort(txs + offsets[b], counts[b], sizeof(tx_spool_rec_t), cmp_tx_rec);
        }
    }
}

/* O(N) 8-bit LSD radix sort on spend_rec_t.output_id (skips zero upper bytes). */
static void radix_sort_spends_by_out(spend_rec_t *recs, size_t n) {
    if (n <= 1) return;
    if (n <= 2048) {
        qsort(recs, n, sizeof(spend_rec_t), cmp_spend_by_out);
        return;
    }

    uint64_t max_id = 0;
    for (size_t i = 0; i < n; i++) {
        if (recs[i].output_id > max_id) max_id = recs[i].output_id;
    }

    spend_rec_t *tmp = malloc(n * sizeof(spend_rec_t));
    if (!tmp) {
        qsort(recs, n, sizeof(spend_rec_t), cmp_spend_by_out);
        return;
    }

    spend_rec_t *src = recs;
    spend_rec_t *dst = tmp;
    int passes = 0;

    for (int shift = 0; shift < 64; shift += 8) {
        if (shift > 0 && (max_id >> shift) == 0) break;
        size_t counts[256] = {0};
        for (size_t i = 0; i < n; i++) {
            counts[(src[i].output_id >> shift) & 0xFFu]++;
        }
        /* Skip pass if all records share the same byte value. */
        int single = 0;
        for (int b = 0; b < 256; b++) {
            if (counts[b] == n) { single = 1; break; }
        }
        if (single) continue;

        size_t pos[256];
        size_t sum = 0;
        for (int b = 0; b < 256; b++) {
            pos[b] = sum;
            sum += counts[b];
        }
        for (size_t i = 0; i < n; i++) {
            uint8_t k = (uint8_t)((src[i].output_id >> shift) & 0xFFu);
            dst[pos[k]++] = src[i];
        }
        spend_rec_t *sw = src; src = dst; dst = sw;
        passes++;
    }

    if (src != recs) {
        memcpy(recs, src, n * sizeof(spend_rec_t));
    }
    free(tmp);
    (void)passes;
}

/* O(N) 8-bit LSD radix sort on (block_id, in_id) ascending. */
static void radix_sort_spends_by_block(spend_rec_t *recs, size_t n) {
    if (n <= 1) return;
    if (n <= 2048) {
        qsort(recs, n, sizeof(spend_rec_t), cmp_spend_by_block);
        return;
    }

    uint32_t max_blk = 0;
    uint64_t max_in = 0;
    for (size_t i = 0; i < n; i++) {
        if (recs[i].block_id > max_blk) max_blk = recs[i].block_id;
        if (recs[i].in_id > max_in) max_in = recs[i].in_id;
    }

    spend_rec_t *tmp = malloc(n * sizeof(spend_rec_t));
    if (!tmp) {
        qsort(recs, n, sizeof(spend_rec_t), cmp_spend_by_block);
        return;
    }

    spend_rec_t *src = recs;
    spend_rec_t *dst = tmp;

    /* Pass group 1: in_id (least-significant). */
    for (int shift = 0; shift < 64; shift += 8) {
        if (shift > 0 && (max_in >> shift) == 0) break;
        size_t counts[256] = {0};
        for (size_t i = 0; i < n; i++) {
            counts[(src[i].in_id >> shift) & 0xFFu]++;
        }
        int single = 0;
        for (int b = 0; b < 256; b++) {
            if (counts[b] == n) { single = 1; break; }
        }
        if (single) continue;

        size_t pos[256];
        size_t sum = 0;
        for (int b = 0; b < 256; b++) {
            pos[b] = sum;
            sum += counts[b];
        }
        for (size_t i = 0; i < n; i++) {
            uint8_t k = (uint8_t)((src[i].in_id >> shift) & 0xFFu);
            dst[pos[k]++] = src[i];
        }
        spend_rec_t *sw = src; src = dst; dst = sw;
    }

    /* Pass group 2: block_id (most-significant, stable radix preserves in_id order). */
    for (int shift = 0; shift < 32; shift += 8) {
        if (shift > 0 && (max_blk >> shift) == 0) break;
        size_t counts[256] = {0};
        for (size_t i = 0; i < n; i++) {
            counts[(src[i].block_id >> shift) & 0xFFu]++;
        }
        int single = 0;
        for (int b = 0; b < 256; b++) {
            if (counts[b] == n) { single = 1; break; }
        }
        if (single) continue;

        size_t pos[256];
        size_t sum = 0;
        for (int b = 0; b < 256; b++) {
            pos[b] = sum;
            sum += counts[b];
        }
        for (size_t i = 0; i < n; i++) {
            uint8_t k = (uint8_t)((src[i].block_id >> shift) & 0xFFu);
            dst[pos[k]++] = src[i];
        }
        spend_rec_t *sw = src; src = dst; dst = sw;
    }

    if (src != recs) {
        memcpy(recs, src, n * sizeof(spend_rec_t));
    }
    free(tmp);
}

typedef struct {
    uint32_t block_id;
    uint64_t prev_base_out;
    uint32_t prev_n_out;
    uint32_t new_n_out;
} dup_hint_t;

/* Reads an entire file into a newly malloc'd buffer. Empty file returns *out_len=0, *out_buf=NULL. */
static int slurp_file(const char *path, size_t rec_size, void **out_buf, size_t *out_count) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return -1;
    }
    size_t sz = (size_t)st.st_size;
    if (sz == 0) {
        close(fd);
        *out_buf = NULL;
        *out_count = 0;
        return 1;
    }
    if (sz % rec_size != 0) {
        close(fd);
        return -2;
    }
    void *buf = malloc(sz);
    if (!buf) {
        close(fd);
        return 0;
    }
    if (!read_all(fd, (uint8_t *)buf, sz)) {
        free(buf);
        close(fd);
        return -1;
    }
    close(fd);
    *out_buf = buf;
    *out_count = sz / rec_size;
    return 1;
}

/* join_bucket_nif(bucket_id, tx_path, in_path, out_sst_path,
 *                 spends_dir, undo_dir,
 *                 total_outputs, num_spend_ranges,
 *                 total_blocks, num_undo_buckets, use_lz4)
 * -> {:ok, n_txs, n_inputs, dup_hints} | {:error, reason}
 *
 * Streams sorted :txindex directly into a RocksDB SST file at `out_sst_path`
 * (when n_txs > 0) in native C++, eliminating intermediate files and per-row
 * BEAM NIF calls. */
static ERL_NIF_TERM nif_join_bucket(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    unsigned int bucket_id;
    char tx_path[1024], in_path[1024], out_sst_path[1024], spends_dir[1024], undo_dir[1024];
    uint64_t total_outputs;
    unsigned int num_spend_ranges, total_blocks, num_undo_buckets, use_lz4;

    if (!enif_get_uint(env, argv[0], &bucket_id) ||
        !get_path_cstr(env, argv[1], tx_path, sizeof(tx_path)) ||
        !get_path_cstr(env, argv[2], in_path, sizeof(in_path)) ||
        !get_path_cstr(env, argv[3], out_sst_path, sizeof(out_sst_path)) ||
        !get_path_cstr(env, argv[4], spends_dir, sizeof(spends_dir)) ||
        !get_path_cstr(env, argv[5], undo_dir, sizeof(undo_dir)) ||
        !enif_get_uint64(env, argv[6], &total_outputs) ||
        !enif_get_uint(env, argv[7], &num_spend_ranges) ||
        num_spend_ranges == 0 || num_spend_ranges > MAX_BUCKETS ||
        !enif_get_uint(env, argv[8], &total_blocks) ||
        !enif_get_uint(env, argv[9], &num_undo_buckets) ||
        num_undo_buckets == 0 || num_undo_buckets > MAX_BUCKETS ||
        !enif_get_uint(env, argv[10], &use_lz4))
        return enif_make_badarg(env);

    void *tx_raw = NULL;
    size_t n_txs = 0;
    int rc = slurp_file(tx_path, sizeof(tx_spool_rec_t), &tx_raw, &n_txs);
    if (rc == 0) return make_err(env, atom_oom);
    if (rc == -2) return make_err(env, atom_corrupt_spool);
    if (rc < 0) return make_err(env, atom_io_error);

    tx_spool_rec_t *txs = (tx_spool_rec_t *)tx_raw;
    sort_txs_fast(txs, n_txs);

    /* Stream sorted :txindex directly into RocksDB SST and collect BIP30 dups. */
    bulk_sst_writer_t *sst = NULL;
    if (n_txs > 0) {
        sst = bulk_sst_open(out_sst_path, 1, use_lz4 ? 1 : 0);
        if (!sst) {
            free(txs);
            return make_err(env, atom_io_error);
        }
    }

    dup_hint_t *dups = NULL;
    size_t dups_len = 0, dups_cap = 0;

    uint8_t stack_val[4 * 22];
    size_t i = 0;
    while (i < n_txs) {
        size_t j = i + 1;
        while (j < n_txs && memcmp(txs[i].txid, txs[j].txid, 32) == 0) j++;
        size_t count = j - i;
        size_t vlen = count * 22u;
        uint8_t *vbuf = (count <= 4u) ? stack_val : (uint8_t *)malloc(vlen);
        if (!vbuf) {
            bulk_sst_abort(sst);
            free(dups);
            free(txs);
            return make_err(env, atom_oom);
        }

        for (size_t k = i; k < j; k++) {
            uint8_t *entry = vbuf + (k - i) * 22u;
            put_be32(entry, txs[k].block_id);
            put_be24(entry + 4, txs[k].tx_pos);
            put_be24(entry + 7, txs[k].n_out);
            put_be48(entry + 10, txs[k].base_out);
            put_be48(entry + 16, txs[k].base_in);

            if (k > i) {
                /* BIP30 duplicate: occurrence k overwrites k-1. */
                if (dups_len == dups_cap) {
                    size_t ncap = dups_cap ? dups_cap * 2 : 8;
                    dup_hint_t *nd = realloc(dups, ncap * sizeof(dup_hint_t));
                    if (!nd) {
                        if (vbuf != stack_val) free(vbuf);
                        bulk_sst_abort(sst);
                        free(dups);
                        free(txs);
                        return make_err(env, atom_oom);
                    }
                    dups = nd;
                    dups_cap = ncap;
                }
                dups[dups_len].block_id = txs[k].block_id;
                dups[dups_len].prev_base_out = txs[k - 1].base_out;
                dups[dups_len].prev_n_out = txs[k - 1].n_out;
                dups[dups_len].new_n_out = txs[k].n_out;
                dups_len++;
            }
        }

        int put_ok = bulk_sst_put(sst, txs[i].txid, 32, vbuf, vlen);
        if (vbuf != stack_val) free(vbuf);
        if (!put_ok) {
            bulk_sst_abort(sst);
            free(dups);
            free(txs);
            return make_err(env, atom_io_error);
        }
        i = j;
    }

    if (sst && !bulk_sst_finish(sst)) {
        free(dups);
        free(txs);
        return make_err(env, atom_io_error);
    }

    /* Build 65,536-entry prefix index.
     * When all txs in this bucket share the same txid[0] (always true for 256 buckets),
     * index on (txid[1] << 8) | txid[2]; otherwise index on (txid[0] << 8) | txid[1].
     * Both are strictly non-decreasing because `txs` is sorted by memcmp(txid, 32). */
    int single_b0 = (n_txs > 0 && txs[0].txid[0] == txs[n_txs - 1].txid[0]);
    uint8_t b0_val = single_b0 ? txs[0].txid[0] : 0;

    uint32_t *prefix = calloc(65537u, sizeof(uint32_t));
    if (!prefix) {
        free(dups);
        free(txs);
        return make_err(env, atom_oom);
    }
    for (size_t k = 0; k < n_txs; k++) {
        uint32_t pfx = single_b0
            ? (((uint32_t)txs[k].txid[1] << 8) | (uint32_t)txs[k].txid[2])
            : (((uint32_t)txs[k].txid[0] << 8) | (uint32_t)txs[k].txid[1]);
        prefix[pfx + 1u]++;
    }
    for (uint32_t p = 1; p <= 65536u; p++) {
        prefix[p] += prefix[p - 1u];
    }

    /* Stream in_path in chunks and resolve every input against sorted txs. */
    int in_fd = open(in_path, O_RDONLY);
    if (in_fd < 0) {
        free(prefix);
        free(dups);
        free(txs);
        return make_err(env, atom_io_error);
    }

    struct stat in_st;
    if (fstat(in_fd, &in_st) != 0 || ((size_t)in_st.st_size % sizeof(in_spool_rec_t)) != 0) {
        close(in_fd);
        free(prefix);
        free(dups);
        free(txs);
        return make_err(env, atom_corrupt_spool);
    }
    size_t n_ins = (size_t)in_st.st_size / sizeof(in_spool_rec_t);

    /* Open output scatter files lazily (only ranges that receive records). */
    buf_file_t sp_files[MAX_BUCKETS];
    buf_file_t un_files[MAX_BUCKETS];
    for (uint32_t r = 0; r < MAX_BUCKETS; r++) {
        sp_files[r].fd = -1; sp_files[r].len = 0; sp_files[r].buf = NULL;
        un_files[r].fd = -1; un_files[r].len = 0; un_files[r].buf = NULL;
    }

    uint64_t spend_stride = (total_outputs + (uint64_t)num_spend_ranges - 1u) / (uint64_t)num_spend_ranges;
    if (spend_stride == 0) spend_stride = 1;
    double tb_sq = (total_blocks > 0) ? ((double)total_blocks * (double)total_blocks) : 1.0;

    const size_t chunk_recs = 16384u;
    in_spool_rec_t *in_chunk = malloc(chunk_recs * sizeof(in_spool_rec_t));
    if (!in_chunk) {
        close(in_fd);
        free(prefix);
        free(dups);
        free(txs);
        return make_err(env, atom_oom);
    }

    ERL_NIF_TERM err_term = 0;
    size_t remaining = n_ins;
    char pbuf[1152];

    while (remaining > 0 && !err_term) {
        size_t take = (remaining < chunk_recs) ? remaining : chunk_recs;
        if (!read_all(in_fd, (uint8_t *)in_chunk, take * sizeof(in_spool_rec_t))) {
            err_term = make_err(env, atom_io_error);
            break;
        }
        remaining -= take;

        for (size_t k = 0; k < take; k++) {
            const in_spool_rec_t *ir = &in_chunk[k];
            const tx_spool_rec_t *match = NULL;

            if (!single_b0 || ir->prev_txid[0] == b0_val) {
                uint32_t pfx = single_b0
                    ? (((uint32_t)ir->prev_txid[1] << 8) | (uint32_t)ir->prev_txid[2])
                    : (((uint32_t)ir->prev_txid[0] << 8) | (uint32_t)ir->prev_txid[1]);
                uint32_t lo = prefix[pfx];
                uint32_t hi = prefix[pfx + 1u];

                /* Binary search lower bound for prev_txid in [lo, hi). */
                uint32_t l = lo, r = hi;
                while (l < r) {
                    uint32_t m = l + ((r - l) >> 1);
                    if (memcmp(txs[m].txid, ir->prev_txid, 32) < 0) {
                        l = m + 1u;
                    } else {
                        r = m;
                    }
                }

                /* Pick newest matching occurrence strictly before (spend_block_id, spend_tx_pos). */
                while (l < hi && memcmp(txs[l].txid, ir->prev_txid, 32) == 0) {
                    if (txs[l].block_id < ir->spend_block_id ||
                        (txs[l].block_id == ir->spend_block_id && txs[l].tx_pos < ir->spend_tx_pos)) {
                        match = &txs[l];
                    } else {
                        break;
                    }
                    l++;
                }
            }

            if (!match || ir->prev_vout >= match->n_out) {
                err_term = make_err(
                    env,
                    enif_make_tuple3(env, atom_missing_input,
                                     enif_make_uint(env, ir->spend_block_id),
                                     enif_make_uint64(env, ir->spend_in_id)));
                break;
            }

            spend_rec_t sr;
            sr.output_id = match->base_out + (uint64_t)ir->prev_vout;
            sr.in_id = ir->spend_in_id;
            sr.block_id = ir->spend_block_id;
            sr._pad = 0;

            uint32_t sp_r = (uint32_t)(sr.output_id / spend_stride);
            if (sp_r >= num_spend_ranges) sp_r = num_spend_ranges - 1u;
            if (sp_files[sp_r].fd < 0) {
                snprintf(pbuf, sizeof(pbuf), "%s/sp_r%03u_b%03u.bin", spends_dir, sp_r, bucket_id);
                if (!bf_open(&sp_files[sp_r], pbuf, 16u * 1024u)) {
                    err_term = make_err(env, atom_io_error);
                    break;
                }
            }
            if (!bf_write(&sp_files[sp_r], &sr, sizeof(sr), 16u * 1024u)) {
                err_term = make_err(env, atom_io_error);
                break;
            }

            /* Quadratic block bucketing: strictly monotonic in block_id (preserving
             * ascending non-overlapping ranges for Phase 2c streaming) while
             * balancing modern heavy blocks against tiny early blocks. */
            double blk_d = (double)sr.block_id;
            uint32_t un_r = (uint32_t)(((blk_d * blk_d) / tb_sq) * (double)num_undo_buckets);
            if (un_r >= num_undo_buckets) un_r = num_undo_buckets - 1u;
            if (un_files[un_r].fd < 0) {
                snprintf(pbuf, sizeof(pbuf), "%s/un_r%03u_b%03u.bin", undo_dir, un_r, bucket_id);
                if (!bf_open(&un_files[un_r], pbuf, 16u * 1024u)) {
                    err_term = make_err(env, atom_io_error);
                    break;
                }
            }
            if (!bf_write(&un_files[un_r], &sr, sizeof(sr), 16u * 1024u)) {
                err_term = make_err(env, atom_io_error);
                break;
            }
        }
    }

    int close_ok = 1;
    for (uint32_t r = 0; r < num_spend_ranges; r++) {
        if (!bf_close(&sp_files[r])) close_ok = 0;
    }
    for (uint32_t r = 0; r < num_undo_buckets; r++) {
        if (!bf_close(&un_files[r])) close_ok = 0;
    }

    free(in_chunk);
    close(in_fd);
    free(prefix);
    free(txs);

    if (err_term) {
        free(dups);
        return err_term;
    }
    if (!close_ok) {
        free(dups);
        return make_err(env, atom_io_error);
    }

    ERL_NIF_TERM dup_list = enif_make_list(env, 0);
    for (size_t d = dups_len; d > 0; d--) {
        const dup_hint_t *dh = &dups[d - 1];
        ERL_NIF_TERM t = enif_make_tuple4(env,
                                          enif_make_uint(env, dh->block_id),
                                          enif_make_uint64(env, dh->prev_base_out),
                                          enif_make_uint(env, dh->prev_n_out),
                                          enif_make_uint(env, dh->new_n_out));
        dup_list = enif_make_list_cell(env, t, dup_list);
    }
    free(dups);

    return enif_make_tuple4(env, atom_ok,
                            enif_make_uint64(env, n_txs),
                            enif_make_uint64(env, n_ins),
                            dup_list);
}

/* Helper: load a list of spend_rec_t files into one contiguous array. */
static int load_spend_files(ErlNifEnv *env, ERL_NIF_TERM path_list,
                            spend_rec_t **out_recs, size_t *out_count) {
    unsigned int n_files = 0;
    if (!enif_get_list_length(env, path_list, &n_files)) return -3;
    if (n_files == 0) {
        *out_recs = NULL;
        *out_count = 0;
        return 1;
    }

    size_t total_bytes = 0;
    ERL_NIF_TERM cur = path_list, head, tail;
    char pbuf[1024];

    while (enif_get_list_cell(env, cur, &head, &tail)) {
        if (!get_path_cstr(env, head, pbuf, sizeof(pbuf))) return -3;
        struct stat st;
        if (stat(pbuf, &st) != 0) return -1;
        if (((size_t)st.st_size % sizeof(spend_rec_t)) != 0) return -2;
        total_bytes += (size_t)st.st_size;
        cur = tail;
    }

    if (total_bytes == 0) {
        *out_recs = NULL;
        *out_count = 0;
        return 1;
    }

    uint8_t *buf = malloc(total_bytes);
    if (!buf) return 0;

    size_t pos = 0;
    cur = path_list;
    while (enif_get_list_cell(env, cur, &head, &tail)) {
        get_path_cstr(env, head, pbuf, sizeof(pbuf));
        int fd = open(pbuf, O_RDONLY);
        if (fd < 0) { free(buf); return -1; }
        struct stat st;
        if (fstat(fd, &st) != 0) { close(fd); free(buf); return -1; }
        size_t sz = (size_t)st.st_size;
        if (sz > 0 && !read_all(fd, buf + pos, sz)) { close(fd); free(buf); return -1; }
        close(fd);
        pos += sz;
        cur = tail;
    }

    *out_recs = (spend_rec_t *)buf;
    *out_count = total_bytes / sizeof(spend_rec_t);
    return 1;
}

/* sort_spends_range_nif([in_paths], out_sst_path, use_lz4) -> {:ok, count} | {:error, reason}
 * O(N) LSD radix-sorts by output_id ascending, rejects ANY double-spend, and
 * streams <<output_id::64>> => <<block_id::32, in_id::64>> directly into a
 * RocksDB SST file at `out_sst_path` (when count > 0) in native C++. */
static ERL_NIF_TERM nif_sort_spends_range(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    char out_sst_path[1024];
    unsigned int use_lz4;
    if (!get_path_cstr(env, argv[1], out_sst_path, sizeof(out_sst_path)) ||
        !enif_get_uint(env, argv[2], &use_lz4))
        return enif_make_badarg(env);

    spend_rec_t *recs = NULL;
    size_t count = 0;
    int rc = load_spend_files(env, argv[0], &recs, &count);
    if (rc == -3) return enif_make_badarg(env);
    if (rc == 0) return make_err(env, atom_oom);
    if (rc == -2) return make_err(env, atom_corrupt_spool);
    if (rc < 0) return make_err(env, atom_io_error);

    if (count > 1) {
        radix_sort_spends_by_out(recs, count);
        for (size_t i = 1; i < count; i++) {
            if (recs[i].output_id == recs[i - 1].output_id) {
                uint64_t dup_id = recs[i].output_id;
                free(recs);
                return make_err(env, enif_make_tuple2(env, atom_double_spend,
                                                      enif_make_uint64(env, dup_id)));
            }
        }
    }

    if (count > 0) {
        bulk_sst_writer_t *sst = bulk_sst_open(out_sst_path, 1, use_lz4 ? 1 : 0);
        if (!sst) {
            free(recs);
            return make_err(env, atom_io_error);
        }

        for (size_t i = 0; i < count; i++) {
            uint8_t key[8];
            uint8_t val[12];
            put_be64(key, recs[i].output_id);
            put_be32(val, recs[i].block_id);
            put_be64(val + 4, recs[i].in_id);
            if (!bulk_sst_put(sst, key, 8, val, 12)) {
                bulk_sst_abort(sst);
                free(recs);
                return make_err(env, atom_io_error);
            }
        }

        free(recs);
        if (!bulk_sst_finish(sst)) return make_err(env, atom_io_error);
    } else {
        free(recs);
    }

    return enif_make_tuple2(env, atom_ok, enif_make_uint64(env, count));
}

/* sort_undo_bucket_nif([in_paths], out_undo_path) -> {:ok, n_blocks} | {:error, reason}
 * Sorts by (block_id, in_id) ascending and writes framed per-block undo lists:
 *   <<block_id::32, count::32, out_id_0::64, ..., out_id_{count-1}::64>> */
static ERL_NIF_TERM nif_sort_undo_bucket(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    char out_path[1024];
    if (!get_path_cstr(env, argv[1], out_path, sizeof(out_path)))
        return enif_make_badarg(env);

    spend_rec_t *recs = NULL;
    size_t count = 0;
    int rc = load_spend_files(env, argv[0], &recs, &count);
    if (rc == -3) return enif_make_badarg(env);
    if (rc == 0) return make_err(env, atom_oom);
    if (rc == -2) return make_err(env, atom_corrupt_spool);
    if (rc < 0) return make_err(env, atom_io_error);

    if (count > 1) {
        radix_sort_spends_by_block(recs, count);
    }

    buf_file_t out = {.fd = -1, .len = 0, .buf = NULL};
    if (!bf_open(&out, out_path, SPOOL_BUF_BYTES)) {
        free(recs);
        return make_err(env, atom_io_error);
    }

    uint64_t n_blocks = 0;
    size_t i = 0;
    while (i < count) {
        size_t j = i + 1;
        while (j < count && recs[j].block_id == recs[i].block_id) j++;
        uint32_t n = (uint32_t)(j - i);
        uint8_t hdr[8];
        put_be32(hdr, recs[i].block_id);
        put_be32(hdr + 4, n);
        if (!bf_write(&out, hdr, 8, SPOOL_BUF_BYTES)) {
            bf_close(&out);
            free(recs);
            return make_err(env, atom_io_error);
        }
        for (size_t k = i; k < j; k++) {
            uint8_t ob[8];
            put_be64(ob, recs[k].output_id);
            if (!bf_write(&out, ob, 8, SPOOL_BUF_BYTES)) {
                bf_close(&out);
                free(recs);
                return make_err(env, atom_io_error);
            }
        }
        n_blocks++;
        i = j;
    }

    free(recs);
    if (!bf_close(&out)) return make_err(env, atom_io_error);
    return enif_make_tuple2(env, atom_ok, enif_make_uint64(env, n_blocks));
}

/* --- Streaming C++ SstFileWriter NIF resource (for :blocks & :headers) ------ */

typedef struct {
    bulk_sst_writer_t *w;
    int closed;
} sst_writer_res_t;

static void sst_writer_dtor(ErlNifEnv *env, void *obj) {
    (void)env;
    sst_writer_res_t *r = (sst_writer_res_t *)obj;
    if (!r->closed && r->w) {
        r->closed = 1;
        bulk_sst_abort(r->w);
        r->w = NULL;
    }
}

/* sst_writer_open_nif(path, with_bloom, use_lz4) -> {:ok, ref} | {:error, :io_error} */
static ERL_NIF_TERM nif_sst_writer_open(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    char path[1024];
    unsigned int with_bloom, use_lz4;
    if (!get_path_cstr(env, argv[0], path, sizeof(path)) ||
        !enif_get_uint(env, argv[1], &with_bloom) ||
        !enif_get_uint(env, argv[2], &use_lz4))
        return enif_make_badarg(env);

    bulk_sst_writer_t *w = bulk_sst_open(path, with_bloom ? 1 : 0, use_lz4 ? 1 : 0);
    if (!w) return make_err(env, atom_io_error);

    sst_writer_res_t *r = enif_alloc_resource(sst_writer_type, sizeof(sst_writer_res_t));
    if (!r) {
        bulk_sst_abort(w);
        return make_err(env, atom_oom);
    }
    r->w = w;
    r->closed = 0;

    ERL_NIF_TERM term = enif_make_resource(env, r);
    enif_release_resource(r);
    return enif_make_tuple2(env, atom_ok, term);
}

/* sst_writer_put_batch_nif(ref, packed_kv_bin) -> :ok | {:error, :io_error}
 * packed_kv_bin: repeated <<klen::32, key::klen, vlen::32, val::vlen>> in
 * strictly ascending key order. */
static ERL_NIF_TERM nif_sst_writer_put_batch(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    sst_writer_res_t *r;
    ErlNifBinary bin;
    if (!enif_get_resource(env, argv[0], sst_writer_type, (void **)&r) ||
        r->closed || !r->w ||
        !enif_inspect_binary(env, argv[1], &bin))
        return enif_make_badarg(env);

    size_t off = 0;
    while (off < bin.size) {
        if (bin.size - off < 8u) return enif_make_badarg(env);
        uint32_t klen = be32(bin.data + off);
        off += 4u;
        if (bin.size - off < (size_t)klen + 4u) return enif_make_badarg(env);
        const uint8_t *kptr = bin.data + off;
        off += (size_t)klen;
        uint32_t vlen = be32(bin.data + off);
        off += 4u;
        if (bin.size - off < (size_t)vlen) return enif_make_badarg(env);
        const uint8_t *vptr = bin.data + off;
        off += (size_t)vlen;

        if (!bulk_sst_put(r->w, kptr, klen, vptr, vlen)) {
            return make_err(env, atom_io_error);
        }
    }

    return atom_ok;
}

/* sst_writer_finish_nif(ref) -> :ok | {:error, :io_error} */
static ERL_NIF_TERM nif_sst_writer_finish(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    sst_writer_res_t *r;
    if (!enif_get_resource(env, argv[0], sst_writer_type, (void **)&r))
        return enif_make_badarg(env);
    if (r->closed || !r->w) return atom_ok;
    r->closed = 1;
    bulk_sst_writer_t *w = r->w;
    r->w = NULL;
    return bulk_sst_finish(w) ? atom_ok : make_err(env, atom_io_error);
}

static int load(ErlNifEnv *env, void **priv, ERL_NIF_TERM info) {
    (void)priv; (void)info;
    spool_writer_type = enif_open_resource_type(
        env, NULL, "exnode_bulk_spool_writer", spool_writer_dtor, ERL_NIF_RT_CREATE, NULL);
    if (!spool_writer_type) return 1;
    sst_writer_type = enif_open_resource_type(
        env, NULL, "exnode_bulk_sst_writer", sst_writer_dtor, ERL_NIF_RT_CREATE, NULL);
    if (!sst_writer_type) return 1;
    atom_ok = enif_make_atom(env, "ok");
    atom_error = enif_make_atom(env, "error");
    atom_missing_input = enif_make_atom(env, "missing_input");
    atom_double_spend = enif_make_atom(env, "double_spend");
    atom_io_error = enif_make_atom(env, "io_error");
    atom_oom = enif_make_atom(env, "oom");
    atom_corrupt_spool = enif_make_atom(env, "corrupt_spool");
    return 0;
}

static ErlNifFunc funcs[] = {
    {"spool_open_nif", 2, nif_spool_open, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"spool_append_block_nif", 5, nif_spool_append_block, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"spool_close_nif", 1, nif_spool_close, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"join_bucket_nif", 11, nif_join_bucket, ERL_NIF_DIRTY_JOB_CPU_BOUND},
    {"sort_spends_range_nif", 3, nif_sort_spends_range, ERL_NIF_DIRTY_JOB_CPU_BOUND},
    {"sort_undo_bucket_nif", 2, nif_sort_undo_bucket, ERL_NIF_DIRTY_JOB_CPU_BOUND},
    {"sst_writer_open_nif", 3, nif_sst_writer_open, ERL_NIF_DIRTY_JOB_CPU_BOUND},
    {"sst_writer_put_batch_nif", 2, nif_sst_writer_put_batch, ERL_NIF_DIRTY_JOB_CPU_BOUND},
    {"sst_writer_finish_nif", 1, nif_sst_writer_finish, ERL_NIF_DIRTY_JOB_CPU_BOUND},
};

ERL_NIF_INIT(Elixir.Exnode.BulkIBD.Native, funcs, load, NULL, NULL, NULL)
