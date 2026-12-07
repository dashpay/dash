// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQMN_BLS24_SEAM_H
#define BITCOIN_PQMN_BLS24_SEAM_H

#include <span.h>
#include <support/allocators/secure.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <vector>

/** The operator's key on BLS24-509 (role 4 of a key entry), as far as this code needs the
 *  curve: a key from a seed, its proof of possession, and the check of both. The library is
 *  called directly; this is registration only and does not depend on bls24::Enabled(). */
namespace pqmn {

inline constexpr size_t BLS24_PUBKEY_SIZE{256};
inline constexpr size_t BLS24_SIG_SIZE{64};

/** Whether `pubkey` encodes a point of G2 in the subgroup that is not infinity, and `pop` is
 *  its proof of possession over the 32 bytes of `m_pop`, under the curve's proof-of-possession
 *  tag. */
[[nodiscard]] bool VerifyBls24OperatorKey(Span<const uint8_t> pubkey, Span<const uint8_t> pop, const uint256& m_pop);

/** The secret and the public key of a seed of 32 bytes or more (KeyGen). */
[[nodiscard]] bool Bls24KeyFromSeed(Span<const uint8_t> seed, SecureVector& secret, std::vector<uint8_t>& pubkey);

/** The proof of possession of `secret` over the 32 bytes of `m_pop`. */
[[nodiscard]] std::vector<uint8_t> Bls24ProvePossession(Span<const uint8_t> secret, const uint256& m_pop);

} // namespace pqmn

#endif // BITCOIN_PQMN_BLS24_SEAM_H
