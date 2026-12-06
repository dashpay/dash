// Copyright (c) 2023-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_ASSETLOCKTX_H
#define BITCOIN_EVO_ASSETLOCKTX_H

#include <bls/bls.h>
#include <consensus/amount.h>
#include <gsl/pointers.h>
#include <kernel/cs_main.h> // IWYU pragma: export
#include <primitives/transaction.h>
#include <serialize.h>
#include <sync.h>
#include <threadsafety.h>
#include <univalue.h>

#include <optional>

class CBlockIndex;
class CChain;
class CRangesSet;
class TxValidationState;
struct RPCResult;
namespace llmq {
class CQuorumManager;
} // namespace llmq
namespace node {
class BlockManager;
} // namespace node

class CAssetLockPayload
{
public:
    static constexpr uint8_t INITIAL_VERSION = 1;
    static constexpr uint8_t CURRENT_VERSION = 2;
    static constexpr auto SPECIALTX_TYPE = TRANSACTION_ASSET_LOCK;

private:
    uint8_t nVersion{CURRENT_VERSION};
    std::vector<CTxOut> creditOutputs;

public:
    explicit CAssetLockPayload(const std::vector<CTxOut>& creditOutputs, uint8_t nVersion = CURRENT_VERSION) :
        nVersion(nVersion), creditOutputs(creditOutputs)
    {}

    CAssetLockPayload() = default;

    SERIALIZE_METHODS(CAssetLockPayload, obj)
    {
        READWRITE(
            obj.nVersion,
            obj.creditOutputs
        );
    }

    std::string ToString() const;

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;

    // getters
    uint8_t getVersion() const
    {
        return nVersion;
    }

    const std::vector<CTxOut>& getCreditOutputs() const
    {
        return creditOutputs;
    }
};

class CAssetUnlockPayload
{
public:
    static constexpr uint8_t INITIAL_VERSION = 1;
    /** Serialized identically to version 1, but the transaction hash excludes the quorum signing
     *  info (requestedHeight, quorumHash, quorumSig) so every re-signed instance of one withdrawal
     *  shares one txid; see IsAssetUnlockWithStableTxid(). Gated on DEPLOYMENT_V24. */
    static constexpr uint8_t CURRENT_VERSION = 2;
    /** The quorum signing info names the scheme of the quorum that signed and carries the signature
     *  as a byte string. This is the version of every withdrawal once a Platform quorum type on
     *  BLS24-509 signs them. Its txid is stable as that of version 2 is. */
    static constexpr uint8_t SCHEME_VERSION = ASSET_UNLOCK_SCHEME_VERSION;
    static constexpr uint8_t SCHEME_BLS24_509 = 1;
    static constexpr auto SPECIALTX_TYPE = TRANSACTION_ASSET_UNLOCK;
    static_assert(CURRENT_VERSION >= ASSET_UNLOCK_STABLE_TXID_VERSION);

    static constexpr size_t MAXIMUM_WITHDRAWALS = 32;

private:
    uint8_t nVersion{CURRENT_VERSION};
    uint64_t index{0};
    uint32_t fee{0};
    uint32_t requestedHeight{0};
    uint256 quorumHash{0};
    //! From SCHEME_VERSION on: what signed. Kept apart from the signature, as the message that is
    //! signed names the scheme and has no signature.
    uint8_t scheme{0};
    CBLSSignature quorumSig{};

    //! The signature as version 3 writes it: the bytes of one of BLS24-509, or none. What a quorum
    //! signs is the payload without a proof.
    [[nodiscard]] std::vector<uint8_t> GetProof() const
    {
        return quorumSig.IsBls24() ? quorumSig.ToByteVector(BLSScheme::Bls24) : std::vector<uint8_t>{};
    }
    //! Takes what version 3 read. Fails the read on a scheme that is not known, on a proof of the
    //! wrong size and on one that is no signature.
    void SetProof(const std::vector<uint8_t>& proof)
    {
        if (scheme != SCHEME_BLS24_509 || (!proof.empty() && proof.size() != CBLSSignature::SizeFor(BLSScheme::Bls24))) {
            throw std::ios_base::failure("unknown asset unlock scheme or proof size");
        }
        quorumSig.Reset();
        if (proof.empty()) return;
        quorumSig.SetBytes(proof, BLSScheme::Bls24);
        if (!quorumSig.IsValid()) throw std::ios_base::failure("invalid asset unlock proof");
    }

public:
    CAssetUnlockPayload(uint8_t nVersion, uint64_t index, uint32_t fee, uint32_t requestedHeight,
            uint256 quorumHash, const CBLSSignature& quorumSig) :
        nVersion(nVersion),
        index(index),
        fee(fee),
        requestedHeight(requestedHeight),
        quorumHash(quorumHash),
        scheme(nVersion >= SCHEME_VERSION ? SCHEME_BLS24_509 : 0),
        quorumSig(quorumSig)
    {}

    CAssetUnlockPayload() = default;

    SERIALIZE_METHODS(CAssetUnlockPayload, obj)
    {
        READWRITE(
            obj.nVersion,
            obj.index,
            obj.fee,
            obj.requestedHeight,
            obj.quorumHash
        );
        // On a network without BLS24-509 a version above the second is read as it always was
        if (bls24::Enabled() && obj.nVersion >= SCHEME_VERSION) {
            std::vector<uint8_t> proof;
            SER_WRITE(obj, proof = obj.GetProof());
            READWRITE(obj.scheme, LIMITED_VECTOR(proof, CBLSSignature::SizeFor(BLSScheme::Bls24)));
            SER_READ(obj, obj.SetProof(proof));
        } else {
            READWRITE(BLSEncoded(const_cast<CBLSSignature&>(obj.quorumSig), BLSScheme::Basic));
        }
    }

    std::string ToString() const;

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson() const;

    bool VerifySig(const llmq::CQuorumManager& qman, const uint256& msgHash, gsl::not_null<const CBlockIndex*> pindexTip, TxValidationState& state, bool check_sigs, bool bls24_signing = false) const;
    bool VerifySig(const llmq::CQuorumManager& qman, const CChain& chain, const uint256& msgHash,
                   gsl::not_null<const CBlockIndex*> pindexTip, TxValidationState& state, bool check_sigs,
                   bool bls24_signing = false) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    // getters
    uint8_t getVersion() const
    {
        return nVersion;
    }

    uint64_t getIndex() const
    {
        return index;
    }

    uint32_t getFee() const
    {
        return fee;
    }

    uint32_t getRequestedHeight() const
    {
        return requestedHeight;
    }

    const uint256& getQuorumHash() const
    {
        return quorumHash;
    }

    const CBLSSignature& getQuorumSig() const
    {
        return quorumSig;
    }

    //! The size of the payload of the versions before SCHEME_VERSION, whose signature is one of BLS12-381
    static constexpr size_t BLS12_381_PAYLOAD_SIZE{1 + 8 + 4 + 4 + 32 + 96};
    //! The curve of the quorum that signed, by the version of the payload
    bool IsBls24() const { return nVersion >= SCHEME_VERSION; }

    // used by mempool to know when possible to drop a transaction as expired
    static constexpr int HEIGHT_DIFF_EXPIRING = 48;
    int getHeightToExpiry() const
    {
        return requestedHeight + HEIGHT_DIFF_EXPIRING;
    }
};

bool CheckAssetLockTx(const CTransaction& tx, TxValidationState& state, bool is_v24_active);
//! bls24_signing says whether the quorums on BLS24-509 sign in the block the withdrawal is checked
//! for, which decides the Platform quorum type that must have signed it and the payload version.
//! bls24_active says whether pqai2 is active for that block: until it is, a payload
//! of the version that came with the curve is refused as a node without the curve refuses it.
bool CheckAssetUnlockTx(const node::BlockManager& blockman, const llmq::CQuorumManager& qman, const CTransaction& tx,
                        gsl::not_null<const CBlockIndex*> pindexPrev, const std::optional<CRangesSet>& indexes,
                        bool is_v24_active, TxValidationState& state, bool check_sigs = true,
                        bool bls24_signing = false, bool bls24_active = true);
bool CheckAssetUnlockTx(const node::BlockManager& blockman, const llmq::CQuorumManager& qman, const CChain& chain,
                        const CTransaction& tx, gsl::not_null<const CBlockIndex*> pindexPrev,
                        const std::optional<CRangesSet>& indexes, bool is_v24_active, TxValidationState& state,
                        bool check_sigs = true, bool bls24_signing = false, bool bls24_active = true)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
bool GetAssetUnlockFee(const CTransaction& tx, CAmount& txfee, TxValidationState& state);

#endif // BITCOIN_EVO_ASSETLOCKTX_H
