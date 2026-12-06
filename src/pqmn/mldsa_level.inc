// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The functions of one ML-DSA parameter set. Included once per set, by a file that defines
// PQMN_MLDSA_LEVEL (44, 65 or 87), PQMN_MLDSA_PREFIX (the library's symbol prefix for that
// set) and MLD_CONFIG_FILE.

#include <pqmn/mldsa.h>
#include <pqmn/mldsa_level.h>

#include <array>

extern "C" {
#include <pqattest/mldsa-native/mldsa/mldsa_native.h>
}

#define PQMN_CONCAT3_(a, b, c) a##b##c
#define PQMN_CONCAT3(a, b, c) PQMN_CONCAT3_(a, b, c)
#define PQMN_LIB(sym) PQMN_CONCAT3(PQMN_MLDSA_PREFIX, _, sym)
#define PQMN_FN(name) PQMN_CONCAT3(MlDsa, PQMN_MLDSA_LEVEL, name)

namespace pqmn::detail {

static_assert(MLD_CONFIG_PARAMETER_SET == PQMN_MLDSA_LEVEL);
static_assert(MLDSA_SEED_SIZE == MLDSA_SEEDBYTES);
static_assert(MLDSA_RND_SIZE == MLDSA_RNDBYTES);

bool PQMN_FN(KeyGen)(const uint8_t* seed, uint8_t* pubkey, uint8_t* seckey)
{
    return PQMN_LIB(keypair_internal)(pubkey, seckey, seed) == 0;
}

bool PQMN_FN(Sign)(const uint8_t* seckey, Span<const uint8_t> msg, Span<const uint8_t> context, const uint8_t* rnd,
                   uint8_t* sig)
{
    std::array<uint8_t, MLD_DOMAIN_SEPARATION_MAX_BYTES> prefix;
    const size_t prefix_len{PQMN_LIB(prepare_domain_separation_prefix)(prefix.data(), nullptr, 0, context.data(),
                                                                       context.size(), MLD_PREHASH_NONE)};
    if (prefix_len == 0) return false;
    return PQMN_LIB(signature_internal)(sig, msg.data(), msg.size(), prefix.data(), prefix_len, rnd, seckey,
                                        /*externalmu=*/0) == 0;
}

bool PQMN_FN(Verify)(const uint8_t* pubkey, Span<const uint8_t> msg, Span<const uint8_t> context, const uint8_t* sig)
{
    return PQMN_LIB(verify)(sig, msg.data(), msg.size(), context.data(), context.size(), pubkey) == 0;
}

} // namespace pqmn::detail
