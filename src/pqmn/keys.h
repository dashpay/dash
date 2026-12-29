// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQMN_KEYS_H
#define BITCOIN_PQMN_KEYS_H

#include <mldsa/mldsa65.h>
#include <serialize.h>
#include <span.h>
#include <uint256.h>

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

/** Post-quantum keys of a masternode (dashpay/dips#200, DEPLOYMENT_PQAI): the roles, and the
 *  records that provider transactions carry. */
namespace pqmn {

/** The role a key has for its masternode, numbered as on the wire. Every role's key is ML-DSA-65. */
enum class MnKeyRole : uint8_t {
    OWNER = 1,
    VOTING = 2,
    OPERATOR = 3, //!< next to the BLS operator key
};

[[nodiscard]] constexpr bool IsValidMnKeyRole(uint8_t value) { return value >= 1 && value <= 3; }
[[nodiscard]] std::string_view MnKeyRoleName(MnKeyRole role);

//! The algorithm id of an ML-DSA-65 public key in a key identifier
inline constexpr uint8_t MN_KEY_ALGORITHM_ML_DSA_65{1};
//! Key entries a payload may carry: one for each role, the operator's BLS24-509 key (role 4) included
inline constexpr size_t MAX_MN_KEY_ENTRIES{4};
inline constexpr size_t BLS24_OPERATOR_KEY_SIZE{256};

/** SHA256d(algorithm id || CompactSize(len) || public key). */
[[nodiscard]] uint256 ComputeMnKeyId(uint8_t algorithm_id, Span<const uint8_t> public_key);

/** A key as it is registered: role, public key, proof of possession. A role that is not known
 *  and a key or proof of another size than its algorithm's can be read and written, and are
 *  not well formed. */
struct MnKeyEntry {
    uint8_t role{0};
    std::vector<uint8_t> pubKey;
    std::vector<uint8_t> pop;

    SERIALIZE_METHODS(MnKeyEntry, obj) { READWRITE(obj.role, obj.pubKey, obj.pop); }

    [[nodiscard]] bool IsWellFormed() const
    {
        return IsValidMnKeyRole(role) && pubKey.size() == mldsa65::PUBLIC_KEY_SIZE && pop.size() == mldsa65::SIGNATURE_SIZE;
    }
    [[nodiscard]] MnKeyRole GetRole() const { return static_cast<MnKeyRole>(role); }
    [[nodiscard]] uint256 GetKeyId() const { return ComputeMnKeyId(MN_KEY_ALGORITHM_ML_DSA_65, pubKey); }

    friend bool operator==(const MnKeyEntry& a, const MnKeyEntry& b) = default;
};

//! Every entry well formed and the roles strictly ascending, so that no role is there twice
[[nodiscard]] bool AreMnKeyEntriesWellFormed(const std::vector<MnKeyEntry>& keys);

/** A post-quantum signature with the public key that made it. The masternode state holds the
 *  identifier of the key, so the key travels with the signature. */
struct MnKeySignature {
    std::vector<uint8_t> pubKey;
    std::vector<uint8_t> sig;

    SERIALIZE_METHODS(MnKeySignature, obj) { READWRITE(obj.pubKey, obj.sig); }

    [[nodiscard]] bool IsNull() const { return pubKey.empty() && sig.empty(); }

    friend bool operator==(const MnKeySignature& a, const MnKeySignature& b) = default;
};

} // namespace pqmn

#endif // BITCOIN_PQMN_KEYS_H
