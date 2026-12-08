/*
 * native/bulk_ibd_nif/sst_writer.h
 *
 * Thin C ABI wrapper over rocksdb::SstFileWriter for zero-overhead multi-core
 * bulk SST emission directly from bulk_ibd_nif.c (ERL_NIF_DIRTY_JOB_CPU_BOUND).
 */
#ifndef EXNODE_BULK_SST_WRITER_H
#define EXNODE_BULK_SST_WRITER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bulk_sst_writer bulk_sst_writer_t;

bulk_sst_writer_t *bulk_sst_open(const char *path, int with_bloom, int use_lz4);

int bulk_sst_put(bulk_sst_writer_t *w,
                 const uint8_t *key, size_t klen,
                 const uint8_t *val, size_t vlen);

int bulk_sst_finish(bulk_sst_writer_t *w);

void bulk_sst_abort(bulk_sst_writer_t *w);

#ifdef __cplusplus
}
#endif

#endif
