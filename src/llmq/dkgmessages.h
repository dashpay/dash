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
class CDKGContribution
{
public:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 proTxHash;
    BLSVerificationVectorPtr vvec;
    std::shared_ptr<CBLSIESMultiRecipientObjects<CBLSSecretKey>> contributions;
    CBLSSignature sig;

public:
    //! Every key and signature of a DKG message is on the curve of the quorum type it names
    [[nodiscard]] BLSScheme Scheme() const { return Consensus::LLMQScheme(llmqType); }

    template <typename Stream>
    inline void SerializeWithoutSig(Stream& s) const
    {
        s << std23::to_underlying(llmqType);
        s << quorumHash;
        s << proTxHash;
        WriteCompactSize(s, vvec->size());
        for (const CBLSPublicKey& coefficient : *vvec) {
            coefficient.Serialize(s, Scheme());
        }
        s << *contributions;
    }
    template <typename Stream>
    inline void Serialize(Stream& s) const
    {
        SerializeWithoutSig(s);
        sig.Serialize(s, Scheme());
    }
    template <typename Stream>
    inline void Unserialize(Stream& s)
    {
        std::vector<CBLSPublicKey> tmp1;
        CBLSIESMultiRecipientObjects<CBLSSecretKey> tmp2;

        s >> llmqType;
        s >> quorumHash;
        s >> proTxHash;
        for (uint64_t i = 0, size = ReadCompactSize(s); i < size; i++) {
            tmp1.emplace_back().Unserialize(s, Scheme());
        }
        tmp2.curve = BLSCurveOf(Scheme());
        s >> tmp2;
        sig.Unserialize(s, Scheme());

        vvec = std::make_shared<std::vector<CBLSPublicKey>>(std::move(tmp1));
        contributions = std::make_shared<CBLSIESMultiRecipientObjects<CBLSSecretKey>>(std::move(tmp2));
    }

    [[nodiscard]] uint256 GetSignHash() const
    {
        HashWriter hw{};
        SerializeWithoutSig(hw);
        CBLSSignature().Serialize(hw, Scheme());
        return hw.GetHash();
    }
};

class CDKGComplaint
{
public:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 proTxHash;
    std::vector<bool> badMembers;
    std::vector<bool> complainForMembers;
    CBLSSignature sig;

public:
    CDKGComplaint() = default;
    explicit CDKGComplaint(const Consensus::LLMQParams& params) :
            badMembers(static_cast<size_t>(params.size)), complainForMembers(static_cast<size_t>(params.size)) {};

    SERIALIZE_METHODS(CDKGComplaint, obj)
    {
        READWRITE(
                obj.llmqType,
                obj.quorumHash,
                obj.proTxHash,
                DYNBITSET(obj.badMembers),
                DYNBITSET(obj.complainForMembers)
                );
        // In a statement of its own: the scheme is that of the type read above
        READWRITE(BLSEncoded(const_cast<CBLSSignature&>(obj.sig), Consensus::LLMQScheme(obj.llmqType)));
    }

    [[nodiscard]] uint256 GetSignHash() const
    {
        CDKGComplaint tmp(*this);
        tmp.sig = CBLSSignature();
        return ::SerializeHash(tmp);
    }
};

class CDKGJustification
{
public:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 proTxHash;
    struct Contribution {
        uint32_t index{0};
        CBLSSecretKey key;
    };
    std::vector<Contribution> contributions;
    CBLSSignature sig;

public:
    template <typename Stream>
    inline void Serialize(Stream& s) const
    {
        const BLSScheme scheme{Consensus::LLMQScheme(llmqType)};
        s << llmqType << quorumHash << proTxHash;
        WriteCompactSize(s, contributions.size());
        for (const Contribution& contribution : contributions) {
            s << contribution.index;
            contribution.key.Serialize(s, BLSCurveOf(scheme));
        }
        sig.Serialize(s, scheme);
    }
    template <typename Stream>
    inline void Unserialize(Stream& s)
    {
        s >> llmqType >> quorumHash >> proTxHash;
        const BLSScheme scheme{Consensus::LLMQScheme(llmqType)};
        contributions.clear();
        // Every entry is read from the stream, so that a count beyond what follows fails the read
        for (uint64_t i = 0, size = ReadCompactSize(s); i < size; i++) {
            Contribution& contribution{contributions.emplace_back()};
            s >> contribution.index;
            contribution.key.Unserialize(s, BLSCurveOf(scheme));
        }
        sig.Unserialize(s, scheme);
    }

    [[nodiscard]] uint256 GetSignHash() const
    {
        CDKGJustification tmp(*this);
        tmp.sig = CBLSSignature();
        return ::SerializeHash(tmp);
    }
};

// each member commits to a single set of valid members with this message
// then each node aggregate all received premature commitments
// into a single CFinalCommitment, which is only valid if
// enough (>=minSize) premature commitments were aggregated
class CDKGPrematureCommitment
{
public:
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    uint256 proTxHash;
    std::vector<bool> validMembers;

    CBLSPublicKey quorumPublicKey;
    uint256 quorumVvecHash;

    CBLSSignature quorumSig; // threshold sig share of quorumHash+validMembers+pubKeyHash+vvecHash
    CBLSSignature sig; // single member sig of quorumHash+validMembers+pubKeyHash+vvecHash

public:
    CDKGPrematureCommitment() = default;
    explicit CDKGPrematureCommitment(const Consensus::LLMQParams& params) :
            validMembers(static_cast<size_t>(params.size)) {};

    [[nodiscard]] int CountValidMembers() const
    {
        return int(std::count(validMembers.begin(), validMembers.end(), true));
    }

public:
    SERIALIZE_METHODS(CDKGPrematureCommitment, obj)
    {
        READWRITE(
                obj.llmqType,
                obj.quorumHash,
                obj.proTxHash,
                DYNBITSET(obj.validMembers)
                );
        // In a statement of its own: the scheme is that of the type read above
        READWRITE(
                BLSEncoded(const_cast<CBLSPublicKey&>(obj.quorumPublicKey), Consensus::LLMQScheme(obj.llmqType)),
                obj.quorumVvecHash,
                BLSEncoded(const_cast<CBLSSignature&>(obj.quorumSig), Consensus::LLMQScheme(obj.llmqType)),
                BLSEncoded(const_cast<CBLSSignature&>(obj.sig), Consensus::LLMQScheme(obj.llmqType))
                );
    }

    [[nodiscard]] uint256 GetSignHash() const
    {
        return BuildCommitmentHash(llmqType, quorumHash, validMembers, quorumPublicKey, quorumVvecHash, Consensus::LLMQScheme(llmqType));
    }
};
} // namespace llmq

#endif // BITCOIN_LLMQ_DKGMESSAGES_H
