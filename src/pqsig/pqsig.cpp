// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqsig/pqsig.h>

#include <support/cleanse.h>

#include <slh_dsa.h>

#define MLD_CONFIG_FILE "pqsig/mldsa44_config.h"
#include <pqattest/mldsa-native/mldsa/mldsa_native.h>

#include <algorithm>

namespace pqsig {

static_assert(MLDSA44_PUBKEY_SIZE == MLDSA44_PUBLICKEYBYTES);
static_assert(MLDSA44_SECKEY_SIZE == MLDSA44_SECRETKEYBYTES);
static_assert(MLDSA44_SIG_SIZE == MLDSA44_BYTES);
static_assert(MLDSA44_SEED_SIZE == MLDSA_SEEDBYTES);
static_assert(MLDSA44_RND_SIZE == MLDSA_RNDBYTES);

bool MlDsa44KeyGen(Span<const uint8_t> seed, MlDsa44SecKey& seckey, MlDsa44PubKey& pubkey)
{
    if (seed.size() != MLDSA44_SEED_SIZE) return false;
    return dash_mldsa44_keypair_internal(pubkey.data(), seckey.data(), seed.data()) == 0;
}

bool MlDsa44Sign(Span<const uint8_t> message, const MlDsa44SecKey& seckey, Span<const uint8_t> rnd,
                 std::vector<uint8_t>& signature, Span<const uint8_t> context)
{
    if (rnd.size() != MLDSA44_RND_SIZE || context.size() > 255) return false;
    std::array<uint8_t, MLD_DOMAIN_SEPARATION_MAX_BYTES> prefix;
    const size_t prefix_len{dash_mldsa44_prepare_domain_separation_prefix(prefix.data(), nullptr, 0, context.data(), context.size(), MLD_PREHASH_NONE)};
    if (prefix_len == 0) return false;
    signature.assign(MLDSA44_SIG_SIZE, 0);
    if (dash_mldsa44_signature_internal(signature.data(), message.data(), message.size(), prefix.data(), prefix_len, rnd.data(),
                                        seckey.data(), /*externalmu=*/0) != 0) {
        signature.clear();
        return false;
    }
    return true;
}

bool MlDsa44Verify(Span<const uint8_t> message, Span<const uint8_t> signature, Span<const uint8_t> pubkey,
                   Span<const uint8_t> context)
{
    if (pubkey.size() != MLDSA44_PUBKEY_SIZE || signature.size() != MLDSA44_SIG_SIZE || context.size() > 255) return false;
    return dash_mldsa44_verify(signature.data(), message.data(), message.size(), context.data(), context.size(), pubkey.data()) == 0;
}

bool SlhDsaKeyGen(Span<const uint8_t> seed, SlhDsaSecKey& seckey, SlhDsaPubKey& pubkey)
{
    if (seed.size() != SLHDSA_SEED_SIZE) return false;
    return slh_keygen_internal(seckey.data(), pubkey.data(), seed.data(), seed.data() + 16, seed.data() + 32,
                               &slh_dsa_sha2_128s) == 0;
}

bool SlhDsaSign(Span<const uint8_t> message, const SlhDsaSecKey& seckey, Span<const uint8_t> addrnd,
                std::vector<uint8_t>& signature)
{
    if (!addrnd.empty() && addrnd.size() != 16) return false;
    signature.resize(SLHDSA_SIG_SIZE);
    const size_t written{slh_sign(signature.data(), message.data(), message.size(), nullptr, 0, seckey.data(),
                                  addrnd.empty() ? nullptr : addrnd.data(), &slh_dsa_sha2_128s)};
    if (written != SLHDSA_SIG_SIZE) {
        signature.clear();
        return false;
    }
    return true;
}

bool SlhDsaVerify(Span<const uint8_t> message, Span<const uint8_t> signature, Span<const uint8_t> pubkey)
{
    if (pubkey.size() != SLHDSA_PUBKEY_SIZE || signature.size() != SLHDSA_SIG_SIZE) return false;
    return slh_verify(message.data(), message.size(), signature.data(), signature.size(), nullptr, 0, pubkey.data(),
                      &slh_dsa_sha2_128s) == 1;
}

bool ShrincsVerify(Span<const uint8_t> message, Span<const uint8_t> signature, Span<const uint8_t> pubkey)
{
    return shrincs::Verify(message, signature, {}, pubkey);
}

bool SignTyped(uint8_t key_type, Span<const uint8_t> seckey, std::optional<uint64_t> shrincs_state,
               Span<const uint8_t> random, Span<const uint8_t> message, std::vector<uint8_t>& signature)
{
    if (random.size() != SIGN_RANDOM_SIZE) return false;
    const Span<const uint8_t> random16{random.first(16)};
    switch (key_type) {
    case KEY_TYPE_SHRINCS: {
        if (seckey.size() != shrincs::SECKEY_SIZE) return false;
        shrincs::SecKey key;
        std::copy(seckey.begin(), seckey.end(), key.begin());
        auto sig = shrincs::Sign(message, {}, key, shrincs_state, random16);
        memory_cleanse(key.data(), key.size());
        if (!sig) return false;
        signature = std::move(*sig);
        return true;
    }
    case KEY_TYPE_SLHDSA_SHA2_128S: {
        if (seckey.size() != SLHDSA_SECKEY_SIZE) return false;
        SlhDsaSecKey key;
        std::copy(seckey.begin(), seckey.end(), key.begin());
        const bool ok{SlhDsaSign(message, key, random16, signature)};
        memory_cleanse(key.data(), key.size());
        return ok;
    }
    case KEY_TYPE_MLDSA44: {
        if (seckey.size() != MLDSA44_SECKEY_SIZE) return false;
        MlDsa44SecKey key;
        std::copy(seckey.begin(), seckey.end(), key.begin());
        static_assert(SIGN_RANDOM_SIZE == MLDSA44_RND_SIZE);
        const bool ok{MlDsa44Sign(message, key, random, signature)};
        memory_cleanse(key.data(), key.size());
        return ok;
    }
    case KEY_TYPE_MLDSA65: {
        if (seckey.size() != MLDSA65_SECKEY_SIZE) return false;
        MlDsa65SecKey key;
        std::copy(seckey.begin(), seckey.end(), key.begin());
        static_assert(SIGN_RANDOM_SIZE == MLDSA65_RND_SIZE);
        const bool ok{MlDsa65Sign(message, key, random, signature)};
        memory_cleanse(key.data(), key.size());
        return ok;
    }
    }
    return false;
}

} // namespace pqsig
