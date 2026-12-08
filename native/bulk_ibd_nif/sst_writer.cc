/*
 * native/bulk_ibd_nif/sst_writer.cc
 *
 * Direct C++ rocksdb::SstFileWriter wrapper matching Exnode.Store.KV SST
 * format options (16 KiB data blocks, optional 10-bit bloom filter, format
 * version 5, LZ4 compression when enabled).
 */
#include "sst_writer.h"

#include <memory>
#include <string>

#include "rocksdb/filter_policy.h"
#include "rocksdb/options.h"
#include "rocksdb/slice.h"
#include "rocksdb/sst_file_writer.h"
#include "rocksdb/table.h"

struct bulk_sst_writer {
    rocksdb::Options opts;
    std::unique_ptr<rocksdb::SstFileWriter> writer;
};

extern "C" {

bulk_sst_writer_t *bulk_sst_open(const char *path, int with_bloom, int use_lz4) {
    if (!path) return nullptr;

    bulk_sst_writer_t *w = new (std::nothrow) bulk_sst_writer();
    if (!w) return nullptr;

    rocksdb::BlockBasedTableOptions table_opts;
    table_opts.block_size = 16 * 1024;
    table_opts.format_version = 5;
    if (with_bloom) {
        table_opts.filter_policy.reset(rocksdb::NewBloomFilterPolicy(10, false));
    }

    w->opts.table_factory.reset(rocksdb::NewBlockBasedTableFactory(table_opts));
    w->opts.compression = use_lz4 ? rocksdb::kLZ4Compression : rocksdb::kNoCompression;

    w->writer.reset(new (std::nothrow) rocksdb::SstFileWriter(rocksdb::EnvOptions(), w->opts));
    if (!w->writer) {
        delete w;
        return nullptr;
    }

    rocksdb::Status s = w->writer->Open(std::string(path));
    if (!s.ok()) {
        delete w;
        return nullptr;
    }

    return w;
}

int bulk_sst_put(bulk_sst_writer_t *w,
                 const uint8_t *key, size_t klen,
                 const uint8_t *val, size_t vlen) {
    if (!w || !w->writer) return 0;
    rocksdb::Slice k(reinterpret_cast<const char *>(key), klen);
    rocksdb::Slice v(reinterpret_cast<const char *>(val), vlen);
    return w->writer->Put(k, v).ok() ? 1 : 0;
}

int bulk_sst_finish(bulk_sst_writer_t *w) {
    if (!w) return 0;
    int ok = 0;
    if (w->writer) {
        ok = w->writer->Finish().ok() ? 1 : 0;
    }
    delete w;
    return ok;
}

void bulk_sst_abort(bulk_sst_writer_t *w) {
    delete w;
}

} /* extern "C" */
