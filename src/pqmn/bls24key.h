// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQMN_BLS24KEY_H
#define BITCOIN_PQMN_BLS24KEY_H

#include <support/allocators/secure.h>

#include <cstdint>
#include <optional>
#include <vector>

template <typename C>
class Span;
class uint256;

/** The operator's BLS24-509 key (role 4), as far as masternode registration needs it: the key of a
 *  seed and its proof of possession. */
namespace pqmn {

struct Bls24KeyPair {
    SecureVector secret;
    std::vector<uint8_t> pubkey;
};

//! The library's KeyGen of a seed of at least 32 bytes
[[nodiscard]] std::optional<Bls24KeyPair> Bls24KeyFromSeed(Span<const uint8_t> seed);
[[nodiscard]] std::vector<uint8_t> Bls24ProvePossession(const SecureVector& secret, const uint256& m_pop);
//! False for a key or a proof that is not a point of its group, or is the point at infinity
[[nodiscard]] bool Bls24VerifyPossession(Span<const uint8_t> pubkey, Span<const uint8_t> pop, const uint256& m_pop);

} // namespace pqmn

#endif // BITCOIN_PQMN_BLS24KEY_H
