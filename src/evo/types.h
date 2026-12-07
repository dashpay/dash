// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_TYPES_H
#define BITCOIN_EVO_TYPES_H

#include <bls/scheme.h>

#include <cstdint>
#include <memory>

class CDeterministicMN;

/** Which of an operator's BLS keys signs for it in a block (CDeterministicMNState::OperatorSigningKey), by the
 *  state of pqai2 for that block. */
struct OperatorKeyRules {
    //! pqai2 is active: a key on BLS24-509 (role 4 of the key entries) is the key the masternode is operated with
    bool bls24_active{false};
    //! The quorums on BLS24-509 sign: a masternode without such a key has no operator signature
    bool bls24_signing{false};
};

using CDeterministicMNCPtr = std::shared_ptr<const CDeterministicMN>;

namespace ProTxVersion {
enum : uint16_t {
    LegacyBLS = 1,
    BasicBLS = 2,
    ExtAddr = 3,
};

/** Get highest permissible ProTx version based on flags set. */
[[nodiscard]] constexpr uint16_t GetMax(const bool is_basic_scheme_active, const bool is_extended_addr)
{
    if (is_basic_scheme_active) {
        if (is_extended_addr) {
            // Requires *both* forks to be active to use extended addresses. is_basic_scheme_active could
            // be set to false due to RPC specialization, so we must evaluate is_extended_addr *last* to
            // avoid accidentally upgrading a legacy BLS node to basic BLS due to v24 activation.
            return ProTxVersion::ExtAddr;
        }
        return ProTxVersion::BasicBLS;
    }
    return ProTxVersion::LegacyBLS;
}

/** Scheme used to encode BLS data in a provider transaction or MN state of this version. */
[[nodiscard]] constexpr BLSScheme GetBLSScheme(uint16_t version)
{
    return version == LegacyBLS ? BLSScheme::Legacy : BLSScheme::Basic; // NOLINT(bls-legacy-scheme)
}

} // namespace ProTxVersion

#endif // BITCOIN_EVO_TYPES_H
