// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <mldsa/mldsa65.h>

#include <mldsa/mldsa65_config.h>
#include <random.h>
#include <span.h>
#include <support/cleanse.h>

#include <memory>
#include <utility>

#define MLD_CONFIG_FILE "mldsa/mldsa65_config.h"
#include <mldsa-native/mldsa/mldsa_native.h>

namespace mldsa65 {

static_assert(MLD_CONFIG_PARAMETER_SET == 65);
static_assert(SEED_SIZE == MLDSA_SEEDBYTES);
static_assert(PUBLIC_KEY_SIZE == MLDSA65_PUBLICKEYBYTES);
static_assert(SECRET_KEY_SIZE == MLDSA65_SECRETKEYBYTES);
static_assert(SIGNATURE_SIZE == MLDSA65_BYTES);
static_assert(RANDOMNESS_SIZE == MLDSA_RNDBYTES);

bool KeyGen(Span<const uint8_t> seed, PublicKey& public_key, SecretKeyBytes& secret_key)
{
    if (seed.size() != SEED_SIZE) return false;
    return dash_mldsa65_keypair_internal(public_key.data(), secret_key.data(), seed.data()) == 0;
}

bool Sign(const SecretKeyBytes& secret_key, Span<const uint8_t> message, Span<const uint8_t> context,
          const Randomness& randomness, Signature& signature)
{
    // The library's function that takes a context draws the randomness itself and is not
    // built. This is what it does, with the randomness given: sign M' = 0 || |ctx| || ctx || M.
    std::array<uint8_t, MLD_DOMAIN_SEPARATION_MAX_BYTES> prefix;
    const size_t prefix_size{dash_mldsa65_prepare_domain_separation_prefix(prefix.data(), nullptr, 0, context.data(),
                                                                           context.size(), MLD_PREHASH_NONE)};
    if (prefix_size == 0) {
        signature.fill(0);
        return false;
    }
    return dash_mldsa65_signature_internal(signature.data(), message.data(), message.size(), prefix.data(), prefix_size,
                                           randomness.data(), secret_key.data(), /*externalmu=*/0) == 0;
}

bool Verify(Span<const uint8_t> public_key, Span<const uint8_t> message, Span<const uint8_t> context,
            Span<const uint8_t> signature)
{
    if (public_key.size() != PUBLIC_KEY_SIZE || signature.size() != SIGNATURE_SIZE) return false;
    return dash_mldsa65_verify(signature.data(), message.data(), message.size(), context.data(), context.size(),
                               public_key.data()) == 0;
}

std::optional<SecretKey> SecretKey::FromSeed(Span<const uint8_t> seed)
{
    SecretKey key;
    if (!KeyGen(seed, key.m_public_key, *key.m_secret_key)) return std::nullopt;
    return key;
}

std::optional<Signature> SecretKey::Sign(Span<const uint8_t> message, Span<const uint8_t> context) const
{
    if (!m_secret_key) return std::nullopt;
    Randomness randomness;
    GetStrongRandBytes(randomness);
    std::optional<Signature> signature{std::in_place};
    if (!mldsa65::Sign(*m_secret_key, message, context, randomness, *signature)) signature.reset();
    memory_cleanse(randomness.data(), randomness.size());
    return signature;
}

} // namespace mldsa65
