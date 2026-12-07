// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_DMNSTATE_H
#define BITCOIN_EVO_DMNSTATE_H

#include <bls/bls.h>
#include <bls/bls24_enabled.h>
#include <crypto/sha256.h>
#include <evo/netinfo.h>
#include <evo/providertx.h>
#include <evo/types.h>
#include <netaddress.h>
#include <pubkey.h>
#include <script/script.h>
#include <sync.h>
#include <util/check.h>
#include <util/helpers.h>

#include <array>
#include <memory>
#include <utility>

#include <boost/hana/for_each.hpp>
#include <boost/hana/tuple.hpp>

class CDeterministicMNState;
class CProRegTx;
struct RPCResult;
namespace llmq {
class CFinalCommitment;
} // namespace llmq

class UniValue;

/** The operator's key on BLS24-509 of a masternode state, decoded from the bytes of role 4 the first time it is
 *  asked for. A copy of the state shares what was decoded, and a state whose bytes change decodes them again. */
class Bls24OperatorKeyCache
{
    mutable Mutex m_mutex;
    mutable std::shared_ptr<const std::pair<std::vector<uint8_t>, CBLSPublicKey>> m_decoded GUARDED_BY(m_mutex);

public:
    Bls24OperatorKeyCache() = default;
    Bls24OperatorKeyCache(const Bls24OperatorKeyCache& other) EXCLUSIVE_LOCKS_REQUIRED(!other.m_mutex) :
        m_decoded{WITH_LOCK(other.m_mutex, return other.m_decoded)}
    {
    }
    Bls24OperatorKeyCache& operator=(const Bls24OperatorKeyCache& other)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex, !other.m_mutex)
    {
        if (this != &other) {
            auto decoded{WITH_LOCK(other.m_mutex, return other.m_decoded)};
            LOCK(m_mutex);
            m_decoded = std::move(decoded);
        }
        return *this;
    }
    [[nodiscard]] const CBLSPublicKey& Get(const std::vector<uint8_t>& bytes) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
};

class CDeterministicMNState
{
private:
    int nPoSeBanHeight{-1};

    friend class CDeterministicMNStateDiff;
    friend class CDeterministicMNStateDiffLegacy;

public:
    int nVersion{ProTxVersion::LegacyBLS};

    int nRegisteredHeight{-1};
    int nLastPaidHeight{0};
    int nConsecutivePayments{0};
    int nPoSePenalty{0};
    int nPoSeRevivedHeight{-1};
    uint16_t nRevocationReason{CProUpRevTx::REASON_NOT_SPECIFIED};

    // the block hash X blocks after registration, used in quorum calculations
    uint256 confirmedHash;
    // sha256(proTxHash, confirmedHash) to speed up quorum calculations
    // please note that this is NOT a double-sha256 hash
    uint256 confirmedHashWithProRegTxHash;

    CKeyID keyIDOwner;
    CBLSLazyPublicKey pubKeyOperator;
    [[nodiscard]] BLSScheme OperatorKeyScheme() const
    {
        return ProTxVersion::GetBLSScheme(static_cast<uint16_t>(nVersion));
    }
    [[nodiscard]] BLSEncoded<const CBLSLazyPublicKey> OperatorKey() const
    {
        return {pubKeyOperator, OperatorKeyScheme()};
    }
    //! The operator's key on BLS24-509 (role 4 of its key entries, pq.bls24OperatorKey), on a network that has
    //! the curve. It is what makes the masternode eligible for quorums on that curve and is the key it is operated
    //! with and acts with in them.
    [[nodiscard]] bool HasBls24OperatorKey() const { return bls24::Enabled() && pq.HasBls24OperatorKey(); }
    [[nodiscard]] const CBLSPublicKey& Bls24OperatorKey() const
    {
        Assume(HasBls24OperatorKey());
        return m_bls24_operator_key.Get(pq.bls24OperatorKey);
    }
    //! The key that signs for the operator on the network: mnauth, governance objects and votes, CoinJoin queue and
    //! broadcast messages (decision 6b); provider transactions have their own (OperatorBlsKeyFor). Once pqai2 is active
    //! its key on BLS24-509 if it has one, else its key on BLS12-381; none for a masternode without a key on BLS24-509
    //! where the quorums on that curve sign: it then has no operator signature. Before pqai2 the key on BLS12-381,
    //! whatever role 4 holds, as for a node without the curve.
    [[nodiscard]] const CBLSPublicKey* OperatorSigningKey(OperatorKeyRules rules) const
    {
        if (rules.bls24_active && HasBls24OperatorKey()) return &Bls24OperatorKey();
        return rules.bls24_signing ? nullptr : &pubKeyOperator.Get();
    }
    //! The operator key of a quorum's curve
    [[nodiscard]] const CBLSPublicKey& QuorumOperatorKey(bool bls24) const
    {
        return bls24 ? Bls24OperatorKey() : pubKeyOperator.Get();
    }
    CKeyID keyIDVoting;
    std::shared_ptr<NetInfoInterface> netInfo{nullptr};
    CScript scriptPayout;
    MasternodePayoutShares payouts;
    CollateralShares shares; // non-empty = shared masternode (joinSigs are not kept in state)
    uint32_t nEarlyPeriodBlocks{0};
    CAmount nEarlyPenalty{0};
    CScript scriptOperatorPayout;

    uint160 platformNodeID{};
    uint16_t platformP2PPort{0};
    uint16_t platformHTTPPort{0};

    //! Identifiers of the masternode's lattice keys and the destination its collateral is
    //! locked to (DEPLOYMENT_PQAI). keyIDOwner and keyIDVoting stay what they were: they name
    //! the masternode's owner and voter, and authorise nothing once the lattice key is set.
    pqmn::CMnState pq;

private:
    //! What Bls24OperatorKey() decoded of pq.bls24OperatorKey
    Bls24OperatorKeyCache m_bls24_operator_key;

public:
    //! Set in the stored nVersion of a state whose `pq` is not null, which then follows the
    //! other fields. A state without it is stored as it always was.
    static constexpr int PQMN_STATE_FLAG{1 << 18};

public:
    CDeterministicMNState() = default;
    explicit CDeterministicMNState(const CProRegTx& proTx) :
        nVersion(proTx.nVersion),
        keyIDOwner(proTx.keyIDOwner),
        pubKeyOperator(proTx.pubKeyOperator),
        keyIDVoting(proTx.keyIDVoting),
        netInfo(proTx.netInfo),
        scriptPayout(proTx.scriptPayout),
        payouts(proTx.payouts),
        shares(proTx.shares),
        nEarlyPeriodBlocks(proTx.nEarlyPeriodBlocks),
        nEarlyPenalty(proTx.nEarlyPenalty),
        platformNodeID(proTx.platformNodeID),
        platformP2PPort(proTx.platformP2PPort),
        platformHTTPPort(proTx.platformHTTPPort)
    {
        for (const auto& key : proTx.pqKeys) {
            if (key.GetRole() == pqmn::Role::BLS24_OPERATOR) {
                pq.bls24OperatorKey = key.pubKey;
                continue;
            }
            // the block that registers it sets the height; the registration's check refused a key of any other role
            const bool held{pq.SetKeyId(key.GetRole(), key.GetKeyId(), /*height=*/-1)};
            Assume(held);
        }
    }
    template <typename Stream>
    CDeterministicMNState(deserialize_type, Stream& s) { s >> *this; }

    SERIALIZE_METHODS(CDeterministicMNState, obj)
    {
        int stored_version{0};
        SER_WRITE(obj, stored_version = obj.nVersion | (obj.pq.IsNull() ? 0 : PQMN_STATE_FLAG));
        READWRITE(stored_version);
        SER_READ(obj, obj.nVersion = stored_version & ~PQMN_STATE_FLAG);
        READWRITE(
            obj.nRegisteredHeight,
            obj.nLastPaidHeight,
            obj.nConsecutivePayments,
            obj.nPoSePenalty,
            obj.nPoSeRevivedHeight,
            obj.nPoSeBanHeight,
            obj.nRevocationReason,
            obj.confirmedHash,
            obj.confirmedHashWithProRegTxHash,
            obj.keyIDOwner);
        READWRITE(BLSEncoded(const_cast<CBLSLazyPublicKey&>(obj.pubKeyOperator), obj.OperatorKeyScheme()));
        READWRITE(
            obj.keyIDVoting,
            NetInfoSerWrapper(const_cast<std::shared_ptr<NetInfoInterface>&>(obj.netInfo),
                              obj.nVersion >= ProTxVersion::ExtAddr));
        if (obj.nVersion >= ProTxVersion::ExtAddr) {
            READWRITE(obj.payouts, obj.shares, obj.nEarlyPeriodBlocks, obj.nEarlyPenalty);
        } else {
            READWRITE(obj.scriptPayout);
        }
        READWRITE(
            obj.scriptOperatorPayout,
            obj.platformNodeID);
        if (obj.nVersion < ProTxVersion::ExtAddr) {
            READWRITE(
            obj.platformP2PPort,
            obj.platformHTTPPort);
        }
        if (stored_version & PQMN_STATE_FLAG) {
            READWRITE(obj.pq);
            if (obj.pq.IsNull()) throw std::ios_base::failure("lattice key flag set without data");
        } else {
            SER_READ(obj, obj.pq = pqmn::CMnState{});
        }
    }

    void ResetOperatorFields()
    {
        nVersion = ProTxVersion::LegacyBLS;
        pubKeyOperator = CBLSLazyPublicKey();
        pq.ClearOperatorKey();
        netInfo = NetInfoInterface::MakeNetInfo(nVersion);
        scriptOperatorPayout = CScript();
        nRevocationReason = CProUpRevTx::REASON_NOT_SPECIFIED;
        platformNodeID = uint160();
    }
    void BanIfNotBanned(int height)
    {
        if (!IsBanned()) {
            nPoSeBanHeight = height;
        }
    }
    int GetBannedHeight() const
    {
        return nPoSeBanHeight;
    }
    bool IsBanned() const
    {
        return nPoSeBanHeight != -1;
    }
    //! Whether quorums may draw this masternode: what a simplified list entry says as isValid, what selection
    //! takes, and what the share of keys on BLS24-509 is counted over, so that a light client counts what a node
    //! counts. A rule that excludes more masternodes from quorums belongs here and nowhere else.
    bool IsQuorumSelectable() const { return !IsBanned() && !pq.quorumExcluded; }
    void Revive(int nRevivedHeight)
    {
        nPoSePenalty = 0;
        nPoSeBanHeight = -1;
        nPoSeRevivedHeight = nRevivedHeight;
    }
    /** Whether this is a shared masternode (DIP: decentralized masternode shares) */
    [[nodiscard]] bool IsShared() const { return !shares.empty(); }
    /** The scripts the owner portion of the block reward is paid to: each share's effective
     *  reward script for a shared masternode, otherwise the (possibly DIP-0026 multi-party)
     *  payout list */
    [[nodiscard]] std::vector<CScript> GetOwnerRewardScripts() const;
    void UpdateConfirmedHash(const uint256& _proTxHash, const uint256& _confirmedHash)
    {
        confirmedHash = _confirmedHash;
        CSHA256 h;
        h.Write(_proTxHash.begin(), _proTxHash.size());
        h.Write(_confirmedHash.begin(), _confirmedHash.size());
        h.Finalize(confirmedHashWithProRegTxHash.begin());
    }

public:
    std::string ToString() const;
    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson(MnType nType) const;
};

class CDeterministicMNStateDiff
{
public:
    enum Field : uint32_t {
        Field_nVersion = 0x0001,
        Field_nRegisteredHeight = 0x0002,
        Field_nLastPaidHeight = 0x0004,
        Field_nPoSePenalty = 0x0008,
        Field_nPoSeRevivedHeight = 0x0010,
        Field_nPoSeBanHeight = 0x0020,
        Field_nRevocationReason = 0x0040,
        Field_confirmedHash = 0x0080,
        Field_confirmedHashWithProRegTxHash = 0x0100,
        Field_keyIDOwner = 0x0200,
        Field_pubKeyOperator = 0x0400,
        Field_keyIDVoting = 0x0800,
        Field_netInfo = 0x1000,
        Field_scriptPayout = 0x2000,
        Field_scriptOperatorPayout = 0x4000,
        Field_nConsecutivePayments = 0x8000,
        Field_platformNodeID = 0x10000,
        Field_platformP2PPort = 0x20000,
        Field_platformHTTPPort = 0x40000,
        Field_payouts = 0x80000,
        Field_shares = 0x100000,
        Field_nEarlyPeriodBlocks = 0x200000,
        Field_nEarlyPenalty = 0x400000,
        Field_pq = 0x4000000,
    };

private:
    template <auto CDeterministicMNState::*Field, uint32_t Mask>
    struct Member
    {
        static constexpr uint32_t mask = Mask;
        static auto& get(CDeterministicMNState& state) { return state.*Field; }
        static const auto& get(const CDeterministicMNState& state) { return state.*Field; }
    };

#define DMN_STATE_MEMBER(name) Member<&CDeterministicMNState::name, Field_##name>{}
    static constexpr auto members = boost::hana::make_tuple(
        DMN_STATE_MEMBER(nVersion),
        DMN_STATE_MEMBER(nRegisteredHeight),
        DMN_STATE_MEMBER(nLastPaidHeight),
        DMN_STATE_MEMBER(nPoSePenalty),
        DMN_STATE_MEMBER(nPoSeRevivedHeight),
        DMN_STATE_MEMBER(nPoSeBanHeight),
        DMN_STATE_MEMBER(nRevocationReason),
        DMN_STATE_MEMBER(confirmedHash),
        DMN_STATE_MEMBER(confirmedHashWithProRegTxHash),
        DMN_STATE_MEMBER(keyIDOwner),
        DMN_STATE_MEMBER(pubKeyOperator),
        DMN_STATE_MEMBER(keyIDVoting),
        DMN_STATE_MEMBER(netInfo),
        DMN_STATE_MEMBER(scriptPayout),
        DMN_STATE_MEMBER(payouts),
        DMN_STATE_MEMBER(shares),
        DMN_STATE_MEMBER(nEarlyPeriodBlocks),
        DMN_STATE_MEMBER(nEarlyPenalty),
        DMN_STATE_MEMBER(scriptOperatorPayout),
        DMN_STATE_MEMBER(nConsecutivePayments),
        DMN_STATE_MEMBER(platformNodeID),
        DMN_STATE_MEMBER(platformP2PPort),
        DMN_STATE_MEMBER(platformHTTPPort),
        DMN_STATE_MEMBER(pq)
    );
#undef DMN_STATE_MEMBER

public:
    uint32_t fields{0};
    // we reuse the state class, but only the members as noted by fields are valid
    CDeterministicMNState state;

public:
    CDeterministicMNStateDiff() = default;
    CDeterministicMNStateDiff(const CDeterministicMNState& a, const CDeterministicMNState& b)
    {
        boost::hana::for_each(members, [&](auto&& member) {
            using BaseType = std::decay_t<decltype(member)>;
            if constexpr (BaseType::mask == Field_netInfo) {
                if (util::shared_ptr_not_equal(member.get(a), member.get(b))) {
                    member.get(state) = member.get(b);
                    fields |= member.mask;
                }
            } else if constexpr (BaseType::mask == Field_pubKeyOperator) {
                // operator== compares the point and ignores its encoding. A scheme migration
                // re-encodes the same point, and identical bytes decode to a different point under
                // the other scheme, so either a different encoding or a different scheme is a change.
                if (a.OperatorKey().GetHash() != b.OperatorKey().GetHash() ||
                    a.OperatorKeyScheme() != b.OperatorKeyScheme()) {
                    member.get(state) = member.get(b);
                    fields |= member.mask;
                }
            } else {
                if (member.get(a) != member.get(b)) {
                    member.get(state) = member.get(b);
                    fields |= member.mask;
                }
            }
        });
        if ((fields & Field_pubKeyOperator) || (fields & Field_netInfo)) {
            // pubKeyOperator and netInfo need nVersion
            state.nVersion = b.nVersion;
            fields |= Field_nVersion;
        }
    }
    template <typename Stream>
    CDeterministicMNStateDiff(deserialize_type, Stream& s) { s >> *this; }

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson(MnType nType) const;

    SERIALIZE_METHODS(CDeterministicMNStateDiff, obj)
    {
        READWRITE(VARINT(obj.fields));

        if (((obj.fields & Field_pubKeyOperator) || (obj.fields & Field_netInfo)) && !(obj.fields & Field_nVersion)) {
            // pubKeyOperator and netInfo need nVersion
            throw std::ios_base::failure("Invalid data, nVersion unset when pubKeyOperator or netInfo set");
        }

        boost::hana::for_each(members, [&](auto&& member) {
            using BaseType = std::decay_t<decltype(member)>;
            if constexpr (BaseType::mask == Field_pubKeyOperator) {
                if (obj.fields & member.mask) {
                    READWRITE(BLSEncoded(const_cast<CBLSLazyPublicKey&>(obj.state.pubKeyOperator),
                                         obj.state.OperatorKeyScheme()));
                }
            } else if constexpr (BaseType::mask == Field_netInfo) {
                if (obj.fields & member.mask) {
                    READWRITE(NetInfoSerWrapper(const_cast<std::shared_ptr<NetInfoInterface>&>(obj.state.netInfo),
                                                obj.state.nVersion >= ProTxVersion::ExtAddr));
                }
            } else {
                if (obj.fields & member.mask) {
                    READWRITE(member.get(obj.state));
                }
            }
        });
    }

    void ApplyToState(CDeterministicMNState& target) const
    {
        boost::hana::for_each(members, [&](auto&& member) {
            if (fields & member.mask) {
                member.get(target) = member.get(state);
            }
        });
    }
};

// Legacy deserializer class
class CDeterministicMNStateDiffLegacy
{
private:
    // Legacy field enum with original bit positions
    enum LegacyField : uint32_t {
        LegacyField_nRegisteredHeight = 0x0001,
        LegacyField_nLastPaidHeight = 0x0002,
        LegacyField_nPoSePenalty = 0x0004,
        LegacyField_nPoSeRevivedHeight = 0x0008,
        LegacyField_nPoSeBanHeight = 0x0010,
        LegacyField_nRevocationReason = 0x0020,
        LegacyField_confirmedHash = 0x0040,
        LegacyField_confirmedHashWithProRegTxHash = 0x0080,
        LegacyField_keyIDOwner = 0x0100,
        LegacyField_pubKeyOperator = 0x0200,
        LegacyField_keyIDVoting = 0x0400,
        LegacyField_netInfo = 0x0800,
        LegacyField_scriptPayout = 0x1000,
        LegacyField_scriptOperatorPayout = 0x2000,
        LegacyField_nConsecutivePayments = 0x4000,
        LegacyField_platformNodeID = 0x8000,
        LegacyField_platformP2PPort = 0x10000,
        LegacyField_platformHTTPPort = 0x20000,
        LegacyField_nVersion = 0x40000,
    };

    // Legacy member template with old bit positions
    template <auto CDeterministicMNState::*Field, uint32_t Mask>
    struct LegacyMember {
        static constexpr uint32_t mask = Mask;
        static auto& get(CDeterministicMNState& state) { return state.*Field; }
        static const auto& get(const CDeterministicMNState& state) { return state.*Field; }
    };

#define LEGACY_DMN_STATE_MEMBER(name) \
    LegacyMember<&CDeterministicMNState::name, LegacyField_##name> {}
    static constexpr auto legacy_members = boost::hana::make_tuple(
        LEGACY_DMN_STATE_MEMBER(nRegisteredHeight),
        LEGACY_DMN_STATE_MEMBER(nLastPaidHeight),
        LEGACY_DMN_STATE_MEMBER(nPoSePenalty),
        LEGACY_DMN_STATE_MEMBER(nPoSeRevivedHeight),
        LEGACY_DMN_STATE_MEMBER(nPoSeBanHeight),
        LEGACY_DMN_STATE_MEMBER(nRevocationReason),
        LEGACY_DMN_STATE_MEMBER(confirmedHash),
        LEGACY_DMN_STATE_MEMBER(confirmedHashWithProRegTxHash),
        LEGACY_DMN_STATE_MEMBER(keyIDOwner),
        LEGACY_DMN_STATE_MEMBER(pubKeyOperator),
        LEGACY_DMN_STATE_MEMBER(keyIDVoting),
        LEGACY_DMN_STATE_MEMBER(netInfo),
        LEGACY_DMN_STATE_MEMBER(scriptPayout),
        LEGACY_DMN_STATE_MEMBER(scriptOperatorPayout),
        LEGACY_DMN_STATE_MEMBER(nConsecutivePayments),
        LEGACY_DMN_STATE_MEMBER(platformNodeID),
        LEGACY_DMN_STATE_MEMBER(platformP2PPort),
        LEGACY_DMN_STATE_MEMBER(platformHTTPPort),
        LEGACY_DMN_STATE_MEMBER(nVersion)
    );
#undef LEGACY_DMN_STATE_MEMBER

public:
    uint32_t fields{0};
    CDeterministicMNState state;
    //! Operator key bytes exactly as stored by the legacy diff. The format has no scheme; the
    //! bytes are turned into a key once the owning version is known.
    std::array<uint8_t, CBLSPublicKey::SerSize> pubKeyOperatorBytes{};

    CDeterministicMNStateDiffLegacy() = default;

    //! Build state.pubKeyOperator from pubKeyOperatorBytes under the diff's version when that
    //! field is present, and under legacy otherwise.
    void MaterializeOperatorKeyFromBytes();

    template <typename Stream>
    CDeterministicMNStateDiffLegacy(deserialize_type, Stream& s)
    {
        s >> *this;
    }

    // Used for testing only
    template<typename Stream>
    void Serialize(Stream& s) const
    {
        s << VARINT(fields);

        boost::hana::for_each(legacy_members, [&](auto&& member) {
            using BaseType = std::decay_t<decltype(member)>;
            if constexpr (BaseType::mask == LegacyField_pubKeyOperator) {
                if (fields & member.mask) {
                    // Raw 48 bytes, with no scheme wrapper.
                    s.write(MakeByteSpan(pubKeyOperatorBytes));
                }
            } else if constexpr (BaseType::mask == LegacyField_netInfo) {
                if (fields & member.mask) {
                    // Legacy format supports non-extended addresses only
                    s << NetInfoSerWrapper(const_cast<std::shared_ptr<NetInfoInterface>&>(state.netInfo),
                                                /*is_extended=*/false);
                }
            } else {
                if (fields & member.mask) {
                    s << member.get(state);
                }
            }
        });
    }

    // Deserialize using legacy format
    template<typename Stream>
    void Unserialize(Stream& s)
    {
        s >> VARINT(fields);

        boost::hana::for_each(legacy_members, [&](auto&& member) {
            using BaseType = std::decay_t<decltype(member)>;
            if constexpr (BaseType::mask == LegacyField_pubKeyOperator) {
                if (fields & member.mask) {
                    s.read(AsWritableBytes(Span{pubKeyOperatorBytes.data(), pubKeyOperatorBytes.size()}));
                }
            } else if constexpr (BaseType::mask == LegacyField_netInfo) {
                if (fields & member.mask) {
                    // Legacy format supports non-extended addresses only
                    s >> NetInfoSerWrapper(state.netInfo, /*is_extended=*/false);
                }
            } else {
                if (fields & member.mask) {
                    s >> member.get(state);
                }
            }
        });
        MaterializeOperatorKeyFromBytes();
    }

    // Convert to new format
    CDeterministicMNStateDiff ToNewFormat() const
    {
        CDeterministicMNStateDiff newDiff;
        newDiff.state = state;

        // Convert field bits to new positions
#define LEGACY_DMN_STATE_BITS(name) \
    if (fields & LegacyField_##name) newDiff.fields |= CDeterministicMNStateDiff::Field_##name;
        LEGACY_DMN_STATE_BITS(nVersion)
        LEGACY_DMN_STATE_BITS(nRegisteredHeight)
        LEGACY_DMN_STATE_BITS(nLastPaidHeight)
        LEGACY_DMN_STATE_BITS(nPoSePenalty)
        LEGACY_DMN_STATE_BITS(nPoSeRevivedHeight)
        LEGACY_DMN_STATE_BITS(nPoSeBanHeight)
        LEGACY_DMN_STATE_BITS(nRevocationReason)
        LEGACY_DMN_STATE_BITS(confirmedHash)
        LEGACY_DMN_STATE_BITS(confirmedHashWithProRegTxHash)
        LEGACY_DMN_STATE_BITS(keyIDOwner)
        LEGACY_DMN_STATE_BITS(pubKeyOperator)
        LEGACY_DMN_STATE_BITS(keyIDVoting)
        LEGACY_DMN_STATE_BITS(netInfo)
        LEGACY_DMN_STATE_BITS(scriptPayout)
        LEGACY_DMN_STATE_BITS(scriptOperatorPayout)
        LEGACY_DMN_STATE_BITS(nConsecutivePayments)
        LEGACY_DMN_STATE_BITS(platformNodeID)
        LEGACY_DMN_STATE_BITS(platformP2PPort)
        LEGACY_DMN_STATE_BITS(platformHTTPPort)
#undef LEGACY_DMN_STATE_BITS

        return newDiff;
    }
};

#endif // BITCOIN_EVO_DMNSTATE_H
