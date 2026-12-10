// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_MLDSA_MLDSA65_H
#define BITCOIN_MLDSA_MLDSA65_H

#include <support/allocators/secure.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>

template <typename C>
class Span;

/** ML-DSA-65 (FIPS 204) in the pure mode with a context string, over src/mldsa-native.
 *  Buffers passed to the same call must not overlap, inputs that are only read included. */
namespace mldsa65 {

inline constexpr size_t SEED_SIZE{32};
inline constexpr size_t PUBLIC_KEY_SIZE{1952};
inline constexpr size_t SECRET_KEY_SIZE{4032};
inline constexpr size_t SIGNATURE_SIZE{3309};
inline constexpr size_t RANDOMNESS_SIZE{32};
inline constexpr size_t MAX_CONTEXT_SIZE{255};

using PublicKey = std::array<uint8_t, PUBLIC_KEY_SIZE>;
using Signature = std::array<uint8_t, SIGNATURE_SIZE>;
using SecretKeyBytes = std::array<uint8_t, SECRET_KEY_SIZE>;
using Randomness = std::array<uint8_t, RANDOMNESS_SIZE>;

/** ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6). False for a seed that is not SEED_SIZE bytes. */
[[nodiscard]] bool KeyGen(Span<const uint8_t> seed, PublicKey& public_key, SecretKeyBytes& secret_key);

/** ML-DSA.Sign (FIPS 204, Algorithm 2) with the caller's randomness in place of the generator's.
 *  All-zero randomness is the deterministic variant. SecretKey::Sign is what signs outside of
 *  known-answer tests. `secret_key` is one that KeyGen made: the library does not check it.
 *  False for a context longer than MAX_CONTEXT_SIZE. */
[[nodiscard]] bool Sign(const SecretKeyBytes& secret_key, Span<const uint8_t> message, Span<const uint8_t> context,
                        const Randomness& randomness, Signature& signature);

/** ML-DSA.Verify (FIPS 204, Algorithm 3). False for a public key, signature or context of a wrong size. */
[[nodiscard]] bool Verify(Span<const uint8_t> public_key, Span<const uint8_t> message, Span<const uint8_t> context,
                          Span<const uint8_t> signature);

/** A secret key in locked memory, with its public key. */
class SecretKey
{
    secure_unique_ptr<SecretKeyBytes> m_secret_key{make_secure_unique<SecretKeyBytes>()};
    PublicKey m_public_key{};

    SecretKey() = default;

public:
    /** The key pair of a seed. Nothing for a seed that is not SEED_SIZE bytes. */
    [[nodiscard]] static std::optional<SecretKey> FromSeed(Span<const uint8_t> seed);

    [[nodiscard]] const PublicKey& GetPublicKey() const { return m_public_key; }

    /** The hedged variant of ML-DSA.Sign: every signature takes fresh randomness from the
     *  node's generator. Nothing for a context longer than MAX_CONTEXT_SIZE, or from a key that
     *  was moved from. */
    [[nodiscard]] std::optional<Signature> Sign(Span<const uint8_t> message, Span<const uint8_t> context) const;
};

} // namespace mldsa65

#endif // BITCOIN_MLDSA_MLDSA65_H
