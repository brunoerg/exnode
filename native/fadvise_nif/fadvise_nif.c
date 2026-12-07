/*
 * Advisory OS page-cache eviction for cold append-only archive segments
 * (`:inputs` and `:witness`, ~450 GB write-only during mainnet IBD).
 *
 * Calling `posix_fadvise(..., POSIX_FADV_DONTNEED)` right after fsyncing or
 * rolling a cold segment drops its clean pages from the Linux page cache so
 * 16 GB RAM hosts keep hot output segments and RocksDB `:txindex` pages warm.
 * Non-Linux platforms compile to a no-op returning :ok.
 */
#include <erl_nif.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__)
#include <fcntl.h>
#include <unistd.h>
#endif

static ERL_NIF_TERM atom_ok;

static ERL_NIF_TERM nif_dontneed(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    ErlNifBinary path_bin;
    if (!enif_inspect_binary(env, argv[0], &path_bin)) return enif_make_badarg(env);
#if defined(__linux__)
    if (path_bin.size > 0 && path_bin.size < 4096) {
        char path[4096];
        memcpy(path, path_bin.data, path_bin.size);
        path[path_bin.size] = '\0';
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            (void)posix_fadvise(fd, 0, 0, POSIX_FADV_DONTNEED);
            close(fd);
        }
    }
#endif
    return atom_ok;
}

static int load(ErlNifEnv *env, void **priv, ERL_NIF_TERM info) {
    (void)priv; (void)info;
    atom_ok = enif_make_atom(env, "ok");
    return 0;
}

static ErlNifFunc funcs[] = {
    {"dontneed_nif", 1, nif_dontneed, 0},
};

ERL_NIF_INIT(Elixir.Exnode.Archive.Fadvise, funcs, load, NULL, NULL, NULL)
