// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_COMMITMENT_H
#define BITCOIN_LLMQ_COMMITMENT_H

#include <bls/bls.h>
#include <llmq/params.h>
#include <llmq/types.h>
#include <util/helpers.h>
#include <util/std23.h>

#include <primitives/transaction.h>
#include <util/strencodings.h>

#include <gsl/pointers.h>
#include <univalue.h>

#include <algorithm>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <vector>

class CBlockIndex;
class CDeterministicMNManager;
class ChainstateManager;
class TxValidationState;
template <typename T>
class CCheckQueueControl;
struct RPCResult;
namespace llmq {
class CQuorumSnapshotManager;
struct UtilParameters;
namespace utils {
struct BlsCheck;
} // namespace utils
} // namespace llmq

namespace llmq {
// This message is an aggregation of all received premature commitments and only valid if
// enough (>=threshold) premature commitments were aggregated
// This is mined on-chain as part of TRANSACTION_QUORUM_COMMITMENT
class CFinalCommitment
{
public:
    static constexpr uint16_t LEGACY_BLS_NON_INDEXED_QUORUM_VERSION = 1;
    static constexpr uint16_t LEGACY_BLS_INDEXED_QUORUM_VERSION = 2;
    static constexpr uint16_t BASIC_BLS_NON_INDEXED_QUORUM_VERSION = 3;
    static constexpr uint16_t BASIC_BLS_INDEXED_QUORUM_VERSION = 4;
    //! A commitment of a quorum type on BLS24-509: a 256-byte quorum key and 64-byte signatures
    static constexpr uint16_t BLS24_NON_INDEXED_QUORUM_VERSION = 5;
    static constexpr uint16_t BLS24_INDEXED_QUORUM_VERSION = 6;

    uint16_t nVersion{LEGACY_BLS_NON_INDEXED_QUORUM_VERSION};
    Consensus::LLMQType llmqType{Consensus::LLMQType::LLMQ_NONE};
    uint256 quorumHash;
    int16_t quorumIndex{0};
    std::vector<bool> signers;
    std::vector<bool> validMembers;

    CBLSPublicKey quorumPublicKey;
    uint256 quorumVvecHash;

    CBLSSignature quorumSig; // recovered threshold sig of blockHash+validMembers+pubKeyHash+vvecHash
    CBLSSignature membersSig; // aggregated member sig of blockHash+validMembers+pubKeyHash+vvecHash

public:
    CFinalCommitment() = default;
    CFinalCommitment(const Consensus::LLMQParams& params, const uint256& _quorumHash);

    int CountSigners() const
    {
        return int(std::count(signers.begin(), signers.end(), true));
    }
    int CountValidMembers() const
    {
        return int(std::count(validMembers.begin(), validMembers.end(), true));
    }

    //! bls12_scheme: the scheme of BLS12-381 in force for the block; a commitment of a type on BLS24-509 is checked
    //! on that curve
    bool VerifySignatureAsync(const llmq::UtilParameters& util_params,
                              CCheckQueueControl<utils::BlsCheck>* queue_control, BLSScheme bls12_scheme) const;
    //! std::nullopt skips signature verification; a value verifies signatures under that scheme.
    bool Verify(const llmq::UtilParameters& util_params, std::optional<BLSScheme> sig_scheme) const;
    bool VerifyNull() const;
    bool VerifySizes(const Consensus::LLMQParams& params) const;

    //! Whether the commitment has a version of BLS24-509: 5 or 6, of a type on that curve. A commitment of another type
    //! is read at these versions as at any other it does not know, as it always was.
    [[nodiscard]] constexpr bool HasBls24Version() const
    {
        return Consensus::LLMQCurve(llmqType) == BLSCurve::Bls24_509 &&
               (nVersion == BLS24_NON_INDEXED_QUORUM_VERSION || nVersion == BLS24_INDEXED_QUORUM_VERSION);
    }

    //! Legacy iff nVersion is one of the two legacy-BLS commitment versions, Bls24 iff one of the two of BLS24-509
    [[nodiscard]] constexpr BLSScheme GetBLSScheme() const
    {
        if (HasBls24Version()) return BLSScheme::Bls24;
        return nVersion == LEGACY_BLS_NON_INDEXED_QUORUM_VERSION || nVersion == LEGACY_BLS_INDEXED_QUORUM_VERSION
                   ? BLSScheme::Legacy // NOLINT(bls-legacy-scheme)
                   : BLSScheme::Basic;
    }

    //! A type on BLS24-509 has versions 5 and 6 only
    [[nodiscard]] constexpr bool HasKnownVersion() const
    {
        if (Consensus::LLMQCurve(llmqType) == BLSCurve::Bls24_509) return HasBls24Version();
        return nVersion >= LEGACY_BLS_NON_INDEXED_QUORUM_VERSION && nVersion <= BASIC_BLS_INDEXED_QUORUM_VERSION;
    }

    //! Whether the commitment carries a quorum index, as one of a rotating quorum type does
    [[nodiscard]] constexpr bool IsIndexed() const
    {
        return nVersion == LEGACY_BLS_INDEXED_QUORUM_VERSION || nVersion == BASIC_BLS_INDEXED_QUORUM_VERSION ||
               (HasBls24Version() && nVersion == BLS24_INDEXED_QUORUM_VERSION);
    }

    [[nodiscard]] static constexpr uint16_t GetVersion(const bool is_rotation_enabled, const BLSScheme scheme)
    {
        if (scheme == BLSScheme::Bls24) {
            return is_rotation_enabled ? BLS24_INDEXED_QUORUM_VERSION : BLS24_NON_INDEXED_QUORUM_VERSION;
        }
        if (scheme == BLSScheme::Legacy) { // NOLINT(bls-legacy-scheme)
            return is_rotation_enabled ? LEGACY_BLS_INDEXED_QUORUM_VERSION : LEGACY_BLS_NON_INDEXED_QUORUM_VERSION;
        }
        return is_rotation_enabled ? BASIC_BLS_INDEXED_QUORUM_VERSION : BASIC_BLS_NON_INDEXED_QUORUM_VERSION;
    }

    //! The scheme of a commitment of this type: its curve's for a type on BLS24-509, otherwise the scheme of
    //! BLS12-381 in force after the quorum's base block
    [[nodiscard]] static constexpr BLSScheme SchemeOfType(const Consensus::LLMQType type, const BLSScheme bls12_scheme)
    {
        return Consensus::LLMQCurve(type) == BLSCurve::Bls24_509 ? BLSScheme::Bls24 : bls12_scheme;
    }

public:

    SERIALIZE_METHODS(CFinalCommitment, obj)
    {
        READWRITE(
                obj.nVersion,
                obj.llmqType,
                obj.quorumHash
        );
        if (obj.IsIndexed()) {
            READWRITE(
                    obj.quorumIndex
            );
        }
        READWRITE(DYNBITSET(obj.signers), DYNBITSET(obj.validMembers),
                  BLSEncoded(const_cast<CBLSPublicKey&>(obj.quorumPublicKey), obj.GetBLSScheme()), obj.quorumVvecHash,
                  BLSEncoded(const_cast<CBLSSignature&>(obj.quorumSig), obj.GetBLSScheme()),
                  BLSEncoded(const_cast<CBLSSignature&>(obj.membersSig), obj.GetBLSScheme()));
    }

public:
    bool IsNull() const
    {
        if (std::count(signers.begin(), signers.end(), true) ||
            std::count(validMembers.begin(), validMembers.end(), true)) {
            return false;
        }
        if (quorumPublicKey.IsValid() ||
            !quorumVvecHash.IsNull() ||
            membersSig.IsValid() ||
            quorumSig.IsValid()) {
            return false;
        }
        return true;
    }

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;

private:
    static std::string BitsVectorToHexStr(const std::vector<bool>& vBits)
    {
        std::vector<uint8_t> vBytes((vBits.size() + 7) / 8);
        for (const auto i : util::irange(vBits.size())) {
            vBytes[i / 8] |= vBits[i] << (i % 8);
        }
        return HexStr(vBytes);
    }
};

class CFinalCommitmentTxPayload
{
public:
    static constexpr auto SPECIALTX_TYPE = TRANSACTION_QUORUM_COMMITMENT;
    static constexpr uint16_t CURRENT_VERSION = 1;
public:
    uint16_t nVersion{CURRENT_VERSION};
    uint32_t nHeight{std::numeric_limits<uint32_t>::max()};
    CFinalCommitment commitment;

public:
    SERIALIZE_METHODS(CFinalCommitmentTxPayload, obj)
    {
        READWRITE(obj.nVersion, obj.nHeight, obj.commitment);
    }

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;
};

bool CheckLLMQCommitment(const llmq::UtilParameters& util_params, const CFinalCommitmentTxPayload& qcTx, TxValidationState& state);

uint256 BuildCommitmentHash(Consensus::LLMQType llmqType, const uint256& blockHash, const std::vector<bool>& validMembers,
                            const CBLSPublicKey& pubKey, const uint256& vvecHash, BLSScheme pubkey_scheme);

} // namespace llmq

#endif // BITCOIN_LLMQ_COMMITMENT_H
