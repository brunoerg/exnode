#include <erl_nif.h>
/* Audit-only: loadable NIF library exporting no functions. */
static ErlNifFunc f[] = {{0}};
#define X(m) ERL_NIF_INIT_BODY
#define NAME_(m) #m
#define NAME(m) NAME_(m)
static ErlNifEntry entry = { ERL_NIF_MAJOR_VERSION, ERL_NIF_MINOR_VERSION, NAME(MOD),
  0, f, 0, 0, 0, 0, ERL_NIF_VM_VARIANT, 1, sizeof(ErlNifResourceTypeInit), ERL_NIF_MIN_ERTS_VERSION };
__attribute__((visibility("default"))) ErlNifEntry *nif_init(void) { return &entry; }
