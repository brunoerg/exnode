/*
 * exnode libbitcoin-system script-verification NIF.
 *
 * Links libbitcoin-system v4.0.10784 (pinned) statically. This is the only
 * file that calls it; Exnode.ScriptEngine.LibbitcoinSystem is its Elixir
 * wrapper. Optional: the Makefile builds it only when the library was built.
 *
 * Flags arrive as the kernel's btck_ScriptVerificationFlags bits, so that all
 * engines take the same bitfield, and are translated here.
 *
 * Without the WITNESS flag the kernel ignores witnesses, but libbitcoin fails
 * any input that has one ("unexpected witness") whatever its active rules, so
 * in that case the witnesses are skipped when the transaction is parsed.
 *
 * Safety: libbitcoin's API is noexcept, so an allocation failure inside it
 * terminates the VM. Exceptions of this file's own code are caught.
 *
 * Thread safety: every libbitcoin object is created and destroyed within one
 * call and never shared, so concurrent calls on dirty schedulers are safe.
 */
#include <erl_nif.h>

#include <cstdint>
#include <exception>
#include <vector>

#include <bitcoin/system.hpp>

namespace {

namespace lb = libbitcoin::system;
namespace chain = libbitcoin::system::chain;
namespace machine = libbitcoin::system::machine;

/* btck_ScriptVerificationFlags_* (bitcoinkernel.h, v32.1). */
enum kernel_flags : unsigned int {
    k_p2sh = 1u << 0,
    k_dersig = 1u << 2,
    k_nulldummy = 1u << 4,
    k_checklocktimeverify = 1u << 9,
    k_checksequenceverify = 1u << 10,
    k_witness = 1u << 11,
    k_taproot = 1u << 17,
    k_all = k_p2sh | k_dersig | k_nulldummy | k_checklocktimeverify |
            k_checksequenceverify | k_witness | k_taproot
};

ERL_NIF_TERM atom_ok, atom_error, atom_invalid, atom_bad_tx, atom_input_count_mismatch,
    atom_invalid_flags_combination, atom_missing_previous_output, atom_inputs_overflow,
    atom_engine_exception, atom_external, atom_native;

int load(ErlNifEnv *env, void **, ERL_NIF_TERM) {
    atom_ok = enif_make_atom(env, "ok");
    atom_error = enif_make_atom(env, "error");
    atom_invalid = enif_make_atom(env, "invalid");
    atom_bad_tx = enif_make_atom(env, "bad_tx");
    atom_input_count_mismatch = enif_make_atom(env, "input_count_mismatch");
    atom_invalid_flags_combination = enif_make_atom(env, "invalid_flags_combination");
    atom_missing_previous_output = enif_make_atom(env, "missing_previous_output");
    atom_inputs_overflow = enif_make_atom(env, "inputs_overflow");
    atom_engine_exception = enif_make_atom(env, "engine_exception");
    atom_external = enif_make_atom(env, "external");
    atom_native = enif_make_atom(env, "native");
    return 0;
}

ERL_NIF_TERM error_term(ErlNifEnv *env, ERL_NIF_TERM reason) {
    return enif_make_tuple2(env, atom_error, reason);
}

uint32_t to_rules(unsigned int flags) {
    uint32_t rules = chain::flags::no_rules;
    if (flags & k_p2sh) rules |= chain::flags::bip16_rule;
    if (flags & k_dersig) rules |= chain::flags::bip66_rule;
    if (flags & k_nulldummy) rules |= chain::flags::bip147_rule;
    if (flags & k_checklocktimeverify) rules |= chain::flags::bip65_rule;
    if (flags & k_checksequenceverify) rules |= chain::flags::bip112_rule;
    if (flags & k_witness) rules |= chain::flags::bip141_rule | chain::flags::bip143_rule;
    if (flags & k_taproot) rules |= chain::flags::bip341_rule | chain::flags::bip342_rule;
    return rules;
}

/* The stack choice of transaction::connect_input, which is not public. */
lb::code connect(const chain::context &ctx, const chain::transaction &tx, uint32_t index) {
    const auto &input = *(*tx.inputs_ptr())[index];
    if (input.is_roller() || input.prevout->script().is_roller())
        return machine::interpreter<machine::linked_stack>::connect(ctx, tx, index);
    return machine::interpreter<machine::contiguous_stack>::connect(ctx, tx, index);
}

ERL_NIF_TERM result_term(ErlNifEnv *env, const lb::code &ec) {
    if (!ec) return atom_ok;
    /* About the call, not the script: never proof of an invalid tx. */
    if (ec == lb::error::missing_previous_output)
        return error_term(env, atom_missing_previous_output);
    if (ec == lb::error::inputs_overflow) return error_term(env, atom_inputs_overflow);
    return atom_invalid;
}

/*
 * verify_tx(TxBin, SpentOutputs, Flags) -> {ok, [Result]} | {error, Reason} | badarg
 *   TxBin        :: binary(), serialized transaction (with witness)
 *   SpentOutputs :: [{ScriptPubKey :: binary(), Amount :: integer()}], one per input
 *   Flags        :: non_neg_integer(), subset of k_all
 *   Result       :: ok | invalid | {error, Atom}
 */
ERL_NIF_TERM verify(ErlNifEnv *env, const ERL_NIF_TERM argv[], bool use_range,
                    size_t start, size_t count) {
    ErlNifBinary raw;
    unsigned int nspent, flags;
    if (!enif_inspect_binary(env, argv[0], &raw) ||
        !enif_get_list_length(env, argv[1], &nspent) ||
        !enif_get_uint(env, argv[2], &flags) || (flags & ~static_cast<unsigned int>(k_all)) != 0)
        return enif_make_badarg(env);

    const chain::transaction tx{lb::data_slice{raw.data, raw.data + raw.size},
                                (flags & k_witness) != 0};
    if (!tx.is_valid()) return error_term(env, atom_bad_tx);

    const size_t nin = tx.inputs();
    if (!use_range) count = nin;
    if (nspent != nin || start > nin || count > nin - start)
        return error_term(env, atom_input_count_mismatch);

    /* Every prevout, also for a range: taproot signatures commit to them all. */
    ERL_NIF_TERM list = argv[1], head;
    for (const auto &input : *tx.inputs_ptr()) {
        const ERL_NIF_TERM *tuple;
        int arity;
        ErlNifBinary spk;
        ErlNifSInt64 amount;
        if (!enif_get_list_cell(env, list, &head, &list) ||
            !enif_get_tuple(env, head, &arity, &tuple) || arity != 2 ||
            !enif_inspect_binary(env, tuple[0], &spk) ||
            !enif_get_int64(env, tuple[1], &amount))
            return enif_make_badarg(env);
        input->prevout = lb::to_shared(
            chain::output{static_cast<uint64_t>(amount),
                          chain::script{lb::data_slice{spk.data, spk.data + spk.size}, false}});
    }

    const bool bad_flags = (flags & k_witness) != 0 && (flags & k_p2sh) == 0;
    chain::context ctx{};
    ctx.flags = to_rules(flags);

    std::vector<ERL_NIF_TERM> results;
    results.reserve(count);
    for (size_t i = start; i < start + count; i++)
        results.push_back(bad_flags ? error_term(env, atom_invalid_flags_combination)
                                    : result_term(env, connect(ctx, tx, static_cast<uint32_t>(i))));

    return enif_make_tuple2(env, atom_ok,
                            enif_make_list_from_array(env, results.data(),
                                                      static_cast<unsigned int>(results.size())));
}

ERL_NIF_TERM guarded(ErlNifEnv *env, const ERL_NIF_TERM argv[], bool use_range,
                     size_t start, size_t count) {
    try {
        return verify(env, argv, use_range, start, count);
    } catch (const std::exception &) {
        return error_term(env, atom_engine_exception);
    }
}

ERL_NIF_TERM verify_tx(ErlNifEnv *env, int, const ERL_NIF_TERM argv[]) {
    return guarded(env, argv, false, 0, 0);
}

/* verify_tx_range(TxBin, SpentOutputs, Flags, StartIdx, Count): only those inputs. */
ERL_NIF_TERM verify_tx_range(ErlNifEnv *env, int, const ERL_NIF_TERM argv[]) {
    unsigned int start, count;
    if (!enif_get_uint(env, argv[3], &start) || !enif_get_uint(env, argv[4], &count))
        return enif_make_badarg(env);
    return guarded(env, argv, true, start, count);
}

/* The secp256k1 implementation the library was built with. */
ERL_NIF_TERM secp256k1_backend(ErlNifEnv *, int, const ERL_NIF_TERM[]) {
#if defined(HAVE_SECP256K1)
    return atom_native;
#else
    return atom_external;
#endif
}

ErlNifFunc nif_funcs[] = {
    {"verify_tx_nif", 3, verify_tx, ERL_NIF_DIRTY_JOB_CPU_BOUND},
    {"verify_tx_range_nif", 5, verify_tx_range, ERL_NIF_DIRTY_JOB_CPU_BOUND},
    {"secp256k1_backend_nif", 0, secp256k1_backend, 0},
};

} // namespace

ERL_NIF_INIT(Elixir.Exnode.ScriptEngine.LibbitcoinSystem, nif_funcs, load, NULL, NULL, NULL)
