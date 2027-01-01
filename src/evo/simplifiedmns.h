// Copyright (c) 2017-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_SIMPLIFIEDMNS_H
#define BITCOIN_EVO_SIMPLIFIEDMNS_H

#include <bls/bls.h>
#include <evo/dmn_types.h>
#include <evo/netinfo.h>
#include <evo/providertx.h>
#include <util/helpers.h>

#include <evo/types.h>
#include <node/protocol_version.h>
#include <protocol_ser_params.h>
#include <pubkey.h>
#include <script/script.h>
#include <serialize.h>
#include <uint256.h>

#include <ios>
#include <memory>
#include <stdint.h>
#include <string>
#include <vector>

class BlockValidationState;
enum class BLSScheme : uint8_t;
namespace gsl {
template <class T>
class not_null;
} // namespace gsl

struct RPCResult;

class UniValue;

class CSimplifiedMNListEntry
{
public:
    uint256 proRegTxHash;
    uint256 confirmedHash;
    std::shared_ptr<NetInfoInterface> netInfo{nullptr};
    CBLSLazyPublicKey pubKeyOperator;
    [[nodiscard]] BLSScheme OperatorKeyScheme() const { return ProTxVersion::GetBLSScheme(nVersion); }
    [[nodiscard]] BLSEncoded<const CBLSLazyPublicKey> OperatorKey() const
    {
        return {pubKeyOperator, OperatorKeyScheme()};
    }
    CKeyID keyIDVoting;
    bool isValid{false};
    uint16_t platformHTTPPort{0};
    uint160 platformNodeID{};
    CScript scriptPayout; // mem-only
    MasternodePayoutShares payouts; // mem-only
    CollateralShares shares; // mem-only
    CScript scriptOperatorPayout; // mem-only
    uint16_t nVersion{ProTxVersion::LegacyBLS};
    MnType nType{MnType::Regular};
    //! Identifiers of the post-quantum voting and operator keys, null where there is none
    uint256 votingKeyId;
    uint256 operatorKeyId;

    //! In the version of a message: the byte with the ExtFlags and the fields they name follow the entry.
    //! In the hash they follow whenever there is such a field.
    static constexpr uint16_t EXTENDED_VERSION_FLAG{0x4000};
    enum ExtFlags : uint8_t {
        EXT_VOTING_KEY_ID = 0x02,
        EXT_OPERATOR_KEY_ID = 0x04,
    };
    [[nodiscard]] uint8_t GetExtFlags() const
    {
        return (votingKeyId.IsNull() ? 0 : EXT_VOTING_KEY_ID) | (operatorKeyId.IsNull() ? 0 : EXT_OPERATOR_KEY_ID);
    }

    CSimplifiedMNListEntry() = default;
    CSimplifiedMNListEntry(const uint256& proreg_tx_hash, const uint256& confirmed_hash,
                           const std::shared_ptr<NetInfoInterface>& net_info, const CBLSLazyPublicKey& pubkey_operator,
                           const CKeyID& keyid_voting, bool is_valid, uint16_t platform_http_port,
                           const uint160& platform_node_id, const CScript& script_payout,
                           const MasternodePayoutShares& payouts, const CollateralShares& shares,
                           const CScript& script_operator_payout, uint16_t version, MnType type,
                           const uint256& voting_key_id, const uint256& operator_key_id);

    bool operator==(const CSimplifiedMNListEntry& rhs) const
    {
        return proRegTxHash == rhs.proRegTxHash &&
               confirmedHash == rhs.confirmedHash &&
               util::shared_ptr_equal(netInfo, rhs.netInfo) &&
               pubKeyOperator == rhs.pubKeyOperator &&
               keyIDVoting == rhs.keyIDVoting &&
               isValid == rhs.isValid &&
               nVersion == rhs.nVersion &&
               nType == rhs.nType &&
               platformHTTPPort == rhs.platformHTTPPort &&
               platformNodeID == rhs.platformNodeID &&
               votingKeyId == rhs.votingKeyId &&
               operatorKeyId == rhs.operatorKeyId;
    }

    bool operator!=(const CSimplifiedMNListEntry& rhs) const
    {
        return !(rhs == *this);
    }

    SERIALIZE_METHODS(CSimplifiedMNListEntry, obj)
    {
        const ProtocolSerParams& params = s.template GetParams<ProtocolSerParams>();
        const bool network{params.fmt == ProtocolSerParams::Format::Network};
        const bool can_extend{!network || params.nVersion >= SMNLE_PQ_KEYS_PROTO_VERSION};
        bool is_extended{false};
        SER_WRITE(obj, is_extended = can_extend && obj.GetExtFlags() != 0);
        SER_READ(obj, obj.votingKeyId.SetNull());
        SER_READ(obj, obj.operatorKeyId.SetNull());
        if (network && params.nVersion >= SMNLE_VERSIONED_PROTO_VERSION) {
            uint16_t version{0};
            SER_WRITE(obj, version = obj.nVersion | (is_extended ? EXTENDED_VERSION_FLAG : 0));
            READWRITE(version);
            SER_READ(obj, is_extended = can_extend && (version & EXTENDED_VERSION_FLAG) != 0;
                          obj.nVersion = is_extended ? version & ~EXTENDED_VERSION_FLAG : version);
        }
        READWRITE(obj.proRegTxHash, obj.confirmedHash,
                  NetInfoSerWrapper(const_cast<std::shared_ptr<NetInfoInterface>&>(obj.netInfo),
                                    obj.nVersion >= ProTxVersion::ExtAddr),
                  BLSEncoded(const_cast<CBLSLazyPublicKey&>(obj.pubKeyOperator), obj.OperatorKeyScheme()),
                  obj.keyIDVoting, obj.isValid);
        if (network && params.nVersion < DMN_TYPE_PROTO_VERSION) {
            return;
        }
        if (obj.nVersion >= ProTxVersion::BasicBLS) {
            READWRITE(
                obj.nType);
            if (obj.nType == MnType::Evo) {
                if (obj.nVersion < ProTxVersion::ExtAddr) {
                READWRITE(
                obj.platformHTTPPort);
                }
                READWRITE(
                obj.platformNodeID);
            }
        }
        if (is_extended) {
            uint8_t ext_flags{0};
            SER_WRITE(obj, ext_flags = obj.GetExtFlags());
            READWRITE(ext_flags);
            if (ext_flags & EXT_VOTING_KEY_ID) READWRITE(obj.votingKeyId);
            if (ext_flags & EXT_OPERATOR_KEY_ID) READWRITE(obj.operatorKeyId);
            SER_READ(obj, obj.ThrowIfUnexpected(ext_flags));
        }
    }
    void ThrowIfUnexpected(uint8_t ext_flags) const
    {
        if (ext_flags == 0 || ext_flags != GetExtFlags()) {
            throw std::ios_base::failure("malformed optional fields of a simplified masternode list entry");
        }
    }

    uint256 CalcHash() const;

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    std::string ToString() const;
    [[nodiscard]] UniValue ToJson(bool extended = false) const;
};

class CSimplifiedMNList
{
public:
    std::vector<std::unique_ptr<CSimplifiedMNListEntry>> mnList;

    CSimplifiedMNList() = default;

    // This constructor from std::vector is used in unit-tests
    explicit CSimplifiedMNList(std::vector<std::unique_ptr<CSimplifiedMNListEntry>>&& smlEntries);

    uint256 CalcMerkleRoot(bool* pmutated = nullptr) const;
    bool operator==(const CSimplifiedMNList& rhs) const;
};

bool CalcCbTxMerkleRootMNList(uint256& merkleRootRet, gsl::not_null<std::shared_ptr<const CSimplifiedMNList>> sml,
                              BlockValidationState& state);

#endif // BITCOIN_EVO_SIMPLIFIEDMNS_H
