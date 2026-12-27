// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_DKGMESSAGES_H
#define BITCOIN_LLMQ_DKGMESSAGES_H

#include <llmq/commitment.h>

#include <bls/bls.h>
#include <bls/bls_ies.h>
#include <bls/scheme.h>
#include <hash.h>
#include <llmq/params.h>
#include <serialize.h>
#include <uint256.h>
#include <util/std23.h>

#include <algorithm>
#include <memory>
#include <stddef.h>
#include <stdint.h>
#include <utility>
#include <vector>

namespace llmq {
//! The DKG messages of the quorums of a curve (BLS12_381 or BLS24_509), whose keys and signatures they carry
template <typename Curve>
class DKGContribution
{
public:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 proTxHash;
    typename Curve::VerificationVectorPtr vvec;
    std::shared_ptr<CBLSIESMultiRecipientObjects<typename Curve::SecretKey>> contributions;
    typename Curve::Signature sig;

public:
    template <typename Stream>
    inline void SerializeWithoutSig(Stream& s) const
    {
        s << std23::to_underlying(llmqType);
        s << quorumHash;
        s << proTxHash;
        s << *vvec;
        s << *contributions;
    }
    template <typename Stream>
    inline void Serialize(Stream& s) const
    {
        SerializeWithoutSig(s);
        s << sig;
    }
    template <typename Stream>
    inline void Unserialize(Stream& s)
    {
        std::vector<typename Curve::PublicKey> tmp1;
        CBLSIESMultiRecipientObjects<typename Curve::SecretKey> tmp2;

        s >> llmqType;
        s >> quorumHash;
        s >> proTxHash;
        for (uint64_t i = 0, size = ReadCompactSize(s); i < size; i++) {
            s >> tmp1.emplace_back();
        }
        s >> tmp2;
        s >> sig;

        vvec = std::make_shared<std::vector<typename Curve::PublicKey>>(std::move(tmp1));
        contributions = std::make_shared<CBLSIESMultiRecipientObjects<typename Curve::SecretKey>>(std::move(tmp2));
    }

    [[nodiscard]] uint256 GetSignHash() const
    {
        HashWriter hw{};
        SerializeWithoutSig(hw);
        hw << typename Curve::Signature();
        return hw.GetHash();
    }
};

template <typename Curve>
class DKGComplaint
{
public:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 proTxHash;
    std::vector<bool> badMembers;
    std::vector<bool> complainForMembers;
    typename Curve::Signature sig;

public:
    DKGComplaint() = default;
    explicit DKGComplaint(const Consensus::LLMQParams& params) :
        badMembers(static_cast<size_t>(params.size)),
        complainForMembers(static_cast<size_t>(params.size)) {};

    SERIALIZE_METHODS(DKGComplaint, obj)
    {
        READWRITE(
                obj.llmqType,
                obj.quorumHash,
                obj.proTxHash,
                DYNBITSET(obj.badMembers),
                DYNBITSET(obj.complainForMembers),
                obj.sig
                );
    }

    [[nodiscard]] uint256 GetSignHash() const
    {
        DKGComplaint tmp(*this);
        tmp.sig = typename Curve::Signature();
        return ::SerializeHash(tmp);
    }
};

template <typename Curve>
class DKGJustification
{
public:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 proTxHash;
    struct Contribution {
        uint32_t index{0};
        typename Curve::SecretKey key;
        SERIALIZE_METHODS(Contribution, obj)
        {
            READWRITE(obj.index, obj.key);
        }
    };
    std::vector<Contribution> contributions;
    typename Curve::Signature sig;

public:
    SERIALIZE_METHODS(DKGJustification, obj)
    {
        READWRITE(obj.llmqType, obj.quorumHash, obj.proTxHash, obj.contributions, obj.sig);
    }

    [[nodiscard]] uint256 GetSignHash() const
    {
        DKGJustification tmp(*this);
        tmp.sig = typename Curve::Signature();
        return ::SerializeHash(tmp);
    }
};

// each member commits to a single set of valid members with this message
// then each node aggregate all received premature commitments
// into a single CFinalCommitment, which is only valid if
// enough (>=minSize) premature commitments were aggregated
template <typename Curve>
class DKGPrematureCommitment
{
public:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 proTxHash;
    std::vector<bool> validMembers;

    typename Curve::PublicKey quorumPublicKey;
    uint256 quorumVvecHash;

    typename Curve::Signature quorumSig; // threshold sig share of quorumHash+validMembers+pubKeyHash+vvecHash
    typename Curve::Signature sig;       // single member sig of quorumHash+validMembers+pubKeyHash+vvecHash

public:
    DKGPrematureCommitment() = default;
    explicit DKGPrematureCommitment(const Consensus::LLMQParams& params) :
        validMembers(static_cast<size_t>(params.size)) {};

    [[nodiscard]] int CountValidMembers() const
    {
        return int(std::count(validMembers.begin(), validMembers.end(), true));
    }

public:
    SERIALIZE_METHODS(DKGPrematureCommitment, obj)
    {
        READWRITE(
                obj.llmqType,
                obj.quorumHash,
                obj.proTxHash,
                DYNBITSET(obj.validMembers),
                obj.quorumPublicKey,
                obj.quorumVvecHash,
                obj.quorumSig,
                obj.sig
                );
    }

    [[nodiscard]] uint256 GetSignHash() const
    {
        return BuildCommitmentHash(llmqType, quorumHash, validMembers, quorumPublicKey, quorumVvecHash, BLSScheme::Basic);
    }
};

using CDKGContribution = DKGContribution<BLS12_381>;
using CDKGComplaint = DKGComplaint<BLS12_381>;
using CDKGJustification = DKGJustification<BLS12_381>;
using CDKGPrematureCommitment = DKGPrematureCommitment<BLS12_381>;
} // namespace llmq

#endif // BITCOIN_LLMQ_DKGMESSAGES_H
