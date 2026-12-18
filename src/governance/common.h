// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_GOVERNANCE_COMMON_H
#define BITCOIN_GOVERNANCE_COMMON_H

#include <primitives/transaction.h>
#include <uint256.h>

#include <serialize.h>

#include <cstddef>
#include <stdint.h>
#include <string>
#include <type_traits>
#include <vector>

class SigHashWriter;
struct RPCResult;

class UniValue;

/**
 * This module is a public interface of governance module that can be used
 * in other components such as wallet
 */

enum class GovernanceObject : int {
    UNKNOWN = 0,
    PROPOSAL,
    TRIGGER
};
template<> struct is_serializable_enum<GovernanceObject> : std::true_type {};

namespace Governance {
class Object
{
public:
    static constexpr size_t MAX_SIGNATURE_SIZE{96};
    //! Of a masternode whose entry names a lattice operator key: its BLS signature followed
    //! by the ML-DSA-65 signature of that key. Read only by UnserializeWithLatticeSignature().
    static constexpr size_t MAX_LATTICE_SIGNATURE_SIZE{MAX_SIGNATURE_SIZE + 3309};

    Object() = default;

    Object(const uint256& nHashParent, int nRevision, int64_t nTime, const uint256& nCollateralHash, const std::string& strDataHex);

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;

    uint256 GetHash() const;

    std::string GetDataAsHexString() const;
    std::string GetDataAsPlainString() const;

    /// Object typecode
    GovernanceObject type{GovernanceObject::UNKNOWN};

    /// parent object, 0 is root
    uint256 hashParent{};

    /// object revision in the system
    int revision{0};

    /// time this object was created
    int64_t time{0};

    /// fee-tx
    uint256 collateralHash{};

    /// Masternode info for signed objects
    COutPoint masternodeOutpoint;
    std::vector<unsigned char> vchSig{};

    /// Data field - can be used for anything
    std::vector<unsigned char> vchData;

    SERIALIZE_METHODS(Object, obj)
    {
        READWRITE(
                obj.hashParent,
                obj.revision,
                obj.time,
                obj.collateralHash,
                obj.vchData,
                obj.type,
                obj.masternodeOutpoint
                );
        if (!std::is_same_v<Stream, SigHashWriter>) {
            READWRITE(LIMITED_VECTOR(obj.vchSig, MAX_SIGNATURE_SIZE));
        }
    }

    /** The same object, read where a signature can be that of both operator keys: from disk,
     *  and from the network on a chain where masternodes can have lattice keys. */
    template <typename Stream>
    void UnserializeWithLatticeSignature(Stream& s)
    {
        s >> hashParent >> revision >> time >> collateralHash >> vchData >> type >> masternodeOutpoint;
        s >> LIMITED_VECTOR(vchSig, MAX_LATTICE_SIGNATURE_SIZE);
    }
};
} // namespace Governance

#endif // BITCOIN_GOVERNANCE_COMMON_H
