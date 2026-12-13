// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SLHDSA_SLHDSA128S_H
#define BITCOIN_SLHDSA_SLHDSA128S_H

#include <array>
#include <cstddef>
#include <cstdint>

template <typename C>
class Span;

/** SLH-DSA-SHA2-128s (FIPS 205) in the pure mode with a context string, over src/slhdsa-c.
 *  Buffers passed to the same call must not overlap. */
namespace slhdsa128s {

inline constexpr size_t N{16};
/** SK.seed, SK.prf and PK.seed, in that order */
inline constexpr size_t SEED_SIZE{3 * N};
inline constexpr size_t PUBLIC_KEY_SIZE{2 * N};
inline constexpr size_t SECRET_KEY_SIZE{4 * N};
inline constexpr size_t SIGNATURE_SIZE{7856};
inline constexpr size_t RANDOMNESS_SIZE{N};
inline constexpr size_t MAX_CONTEXT_SIZE{255};

using PublicKey = std::array<uint8_t, PUBLIC_KEY_SIZE>;
using Signature = std::array<uint8_t, SIGNATURE_SIZE>;
using SecretKeyBytes = std::array<uint8_t, SECRET_KEY_SIZE>;
using Randomness = std::array<uint8_t, RANDOMNESS_SIZE>;

/** slh_keygen_internal (FIPS 205, Algorithm 18). False for a seed that is not SEED_SIZE bytes. */
[[nodiscard]] bool KeyGen(Span<const uint8_t> seed, PublicKey& public_key, SecretKeyBytes& secret_key);

/** slh_sign (FIPS 205, Algorithm 22) with the caller's randomness as opt_rand. The deterministic
 *  variant is the randomness PK.seed, bytes 2N to 3N of the secret key. `secret_key` is one that
 *  KeyGen made: the library does not check it. False for a context longer than MAX_CONTEXT_SIZE. */
[[nodiscard]] bool Sign(const SecretKeyBytes& secret_key, Span<const uint8_t> message, Span<const uint8_t> context,
                        const Randomness& randomness, Signature& signature);

/** slh_verify (FIPS 205, Algorithm 24). False for a public key, signature or context of a wrong size. */
[[nodiscard]] bool Verify(Span<const uint8_t> public_key, Span<const uint8_t> message, Span<const uint8_t> context,
                          Span<const uint8_t> signature);

} // namespace slhdsa128s

#endif // BITCOIN_SLHDSA_SLHDSA128S_H
