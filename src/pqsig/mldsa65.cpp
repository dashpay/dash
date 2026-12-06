// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqsig/pqsig.h>

#define MLD_CONFIG_FILE "pqattest/mldsa65_config.h"
#include <pqattest/mldsa-native/mldsa/mldsa_native.h>

namespace pqsig {

static_assert(MLDSA65_PUBKEY_SIZE == MLDSA65_PUBLICKEYBYTES);
static_assert(MLDSA65_SECKEY_SIZE == MLDSA65_SECRETKEYBYTES);
static_assert(MLDSA65_SIG_SIZE == MLDSA65_BYTES);
static_assert(MLDSA65_SEED_SIZE == MLDSA_SEEDBYTES);
static_assert(MLDSA65_RND_SIZE == MLDSA_RNDBYTES);

bool MlDsa65KeyGen(Span<const uint8_t> seed, MlDsa65SecKey& seckey, MlDsa65PubKey& pubkey)
{
    if (seed.size() != MLDSA65_SEED_SIZE) return false;
    return dash_mldsa65_keypair_internal(pubkey.data(), seckey.data(), seed.data()) == 0;
}

bool MlDsa65Sign(Span<const uint8_t> message, const MlDsa65SecKey& seckey, Span<const uint8_t> rnd,
                 std::vector<uint8_t>& signature, Span<const uint8_t> context)
{
    if (rnd.size() != MLDSA65_RND_SIZE || context.size() > 255) return false;
    std::array<uint8_t, MLD_DOMAIN_SEPARATION_MAX_BYTES> prefix;
    const size_t prefix_len{dash_mldsa65_prepare_domain_separation_prefix(prefix.data(), nullptr, 0, context.data(), context.size(), MLD_PREHASH_NONE)};
    if (prefix_len == 0) return false;
    signature.assign(MLDSA65_SIG_SIZE, 0);
    if (dash_mldsa65_signature_internal(signature.data(), message.data(), message.size(), prefix.data(), prefix_len, rnd.data(),
                                        seckey.data(), /*externalmu=*/0) != 0) {
        signature.clear();
        return false;
    }
    return true;
}

bool MlDsa65Verify(Span<const uint8_t> message, Span<const uint8_t> signature, Span<const uint8_t> pubkey,
                   Span<const uint8_t> context)
{
    if (pubkey.size() != MLDSA65_PUBKEY_SIZE || signature.size() != MLDSA65_SIG_SIZE || context.size() > 255) return false;
    return dash_mldsa65_verify(signature.data(), message.data(), message.size(), context.data(), context.size(), pubkey.data()) == 0;
}

} // namespace pqsig
