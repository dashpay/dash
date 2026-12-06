// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQSIG_SHRINCS_H
#define BITCOIN_PQSIG_SHRINCS_H

#include <span.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

/**
 * SHRINCS, a hash-based signature scheme whose public key commits to a stateful
 * path (FXMSS over WOTS+C) and a stateless path (an SLH-DSA variant).
 *
 * This is a C++ port of the Python reference in the draft BIP
 * (https://github.com/SHRINCS/shrincs-bip, commit ab78e53e0973), not a
 * production library: the draft has no security proof yet and may change.
 * Signing is not constant-time.
 */
namespace shrincs {

inline constexpr size_t SEED_SIZE{48};
inline constexpr size_t SECKEY_SIZE{82};
inline constexpr size_t PUBKEY_SIZE{48};
inline constexpr size_t STRUCTURE_OFFSET{64};

inline constexpr uint8_t SHAPE_UNBALANCED{0};
inline constexpr uint8_t SHAPE_BALANCED{1};

inline constexpr unsigned FXMSS_HEIGHT{255};
inline constexpr unsigned BXMSS_MAX_DEPTH{64};
/** Key generation for a balanced tree costs 2**depth one-time keys. This
 *  implementation refuses to compute deeper balanced trees. */
inline constexpr unsigned BXMSS_MAX_SUPPORTED_DEPTH{20};

inline constexpr size_t STATEFUL_SIG_SIZE_MIN{548};
inline constexpr size_t STATEFUL_SIG_SIZE_MAX{4619};
inline constexpr size_t STATELESS_SIG_SIZE{5777};

using Seed = std::array<uint8_t, SEED_SIZE>;
using SecKey = std::array<uint8_t, SECKEY_SIZE>;
using PubKey = std::array<uint8_t, PUBKEY_SIZE>;

/** Whether (shape, depth) names a tree this implementation can generate and sign with. */
bool IsSupportedStructure(uint8_t shape, uint8_t depth);

/** Number of stateful signatures a key with this structure can issue. */
uint64_t StatefulCapacity(uint8_t shape, uint8_t depth);

/** Derive a key pair from a 48-byte seed. Fails on an unsupported structure. */
bool KeyGen(Span<const uint8_t> seed, uint8_t shape, uint8_t depth, SecKey& seckey, PubKey& pubkey);

PubKey PubKeyFromSecKey(const SecKey& seckey);

/**
 * Sign message under ctx (at most 255 bytes).
 *
 * state_ctr is the number of stateful signatures this key has issued. The
 * caller must have durably recorded state_ctr + 1 before calling: signing two
 * different messages with one counter lets an observer forge. Pass nullopt, or
 * a counter past the tree's capacity, for the stateless path.
 *
 * opt_rand, when given, must be 16 bytes and hedges the stateless randomizer.
 */
std::optional<std::vector<uint8_t>> Sign(Span<const uint8_t> message, Span<const uint8_t> ctx, const SecKey& seckey,
                                         std::optional<uint64_t> state_ctr, Span<const uint8_t> opt_rand = {});

bool Verify(Span<const uint8_t> message, Span<const uint8_t> signature, Span<const uint8_t> ctx,
            Span<const uint8_t> pubkey);

/** Whether the signature bytes claim the stateless path. */
bool IsStatelessSignature(Span<const uint8_t> signature);

/**
 * The state counter a well-formed stateful signature was issued with, for a
 * key of the given structure. Does not verify the signature.
 */
std::optional<uint64_t> StateCounterFromSignature(Span<const uint8_t> signature, uint8_t shape, uint8_t depth);

/** Size of the stateful signature issued with state_ctr, or of the stateless one when out of range. */
size_t SignatureSize(uint8_t shape, uint8_t depth, std::optional<uint64_t> state_ctr);

} // namespace shrincs

#endif // BITCOIN_PQSIG_SHRINCS_H
