// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <mldsa/mldsa65.h>

#include <random.h>
#include <span.h>
#include <support/cleanse.h>

#include <memory>
#include <optional>
#include <stdint.h>
#include <utility>

namespace mldsa65 {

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
