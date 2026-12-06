// Copyright (c) 2017-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_CBTX_H
#define BITCOIN_EVO_CBTX_H

#include <bls/bls.h>

#include <chainparams.h>
#include <primitives/transaction.h>
#include <streams.h>

#include <univalue.h>

#include <algorithm>
#include <ios>
#include <optional>
#include <string>
#include <vector>

class BlockValidationState;
class CBlock;
class CBlockIndex;
class CDeterministicMNList;
class TxValidationState;
struct RPCResult;

namespace node {
class BlockManager;
} // namespace node

namespace llmq {
class CQuorumBlockProcessor;
}// namespace llmq

// coinbase transaction
class CCbTx
{
public:
    enum class Version : uint16_t {
        INVALID = 0,
        MERKLE_ROOT_MNLIST = 1,
        MERKLE_ROOT_QUORUMS = 2,
        CLSIG_AND_BALANCE = 3,
        MERKLE_ROOT_ASSETUNLOCKS = 4,
        BLOCK_SIZE_STATE = 5,
        //! The fields of version 5, where they exist, and then the scheme id and the proof of a best ChainLock
        //! of a scheme other than BLS12-381, and the height from which the quorums on BLS24-509 sign. Only on
        //! networks with quorums on BLS24-509.
        CLSIG_SCHEME = 6,
        UNKNOWN,
    };

    static constexpr auto SPECIALTX_TYPE = TRANSACTION_COINBASE;
    Version nVersion{Version::MERKLE_ROOT_QUORUMS};
    int32_t nHeight{0};
    uint256 merkleRootMNList;
    uint256 merkleRootQuorums;
    uint32_t bestCLHeightDiff{0};
    CBLSLazySignature bestCLSignature;
    CAmount creditPoolBalance{0};
    /** Merkle root over the instance hashes of the block's version 2+ asset unlock transactions
     *  (block order; null when there are none). Their txids exclude the quorum signing info, so
     *  the block's merkle root does not commit to it; this root restores that commitment. */
    uint256 merkleRootAssetUnlocks;
    /** Version 5: the Consensus::BlockSizeState the block is mined under, and the serialized size
     *  of its transactions other than the coinbase: what the state of the next block follows from.
     *  They come right after the version 4 fields; later fields come after them. */
    uint64_t blockSizeControl{0};
    uint64_t blockSizeBuffer{0};
    uint32_t blockSizeCounted{0};

    /** Whether version BLOCK_SIZE_STATE exists on the selected chain: whether DEPLOYMENT_PQAI can
     *  activate on it. Where it cannot, the version is unknown and a payload of it is read as one
     *  of the last known version, as it always was. */
    [[nodiscard]] static bool BlockSizeFieldsExist();
    //! Version 6 carries the fields of version 5 under every rule; they hold a state only where the
    //! adaptive rules are in force and are zero elsewhere, which no state is (CheckCbTx)
    [[nodiscard]] bool HasBlockSizeState() const
    {
        return nVersion >= Version::BLOCK_SIZE_STATE && BlockSizeFieldsExist() &&
               (nVersion == Version::BLOCK_SIZE_STATE || blockSizeControl != 0);
    }

    /** The height from which the quorums on BLS24-509 hold the roles they take over, 0 while the
     *  chain has not decided it. The first block to name a height is a block at a decision height
     *  whose parent meets the conditions of the switch; every block after it repeats the height. */
    uint32_t bls24SwitchHeight{0};

    SERIALIZE_METHODS(CCbTx, obj)
    {
        READWRITE(obj.nVersion, obj.nHeight, obj.merkleRootMNList);

        if (obj.nVersion >= Version::MERKLE_ROOT_QUORUMS) {
            READWRITE(obj.merkleRootQuorums);
            if (obj.nVersion >= Version::CLSIG_AND_BALANCE) {
                READWRITE(COMPACTSIZE(obj.bestCLHeightDiff));
                // The 96 bytes of a signature of BLS12-381. A ChainLock of another scheme leaves
                // them zero, as no ChainLock does, and is in the proof below.
                if (ser_action.ForRead() || obj.bestCLSignature.NativeScheme() != BLSScheme::Bls24) {
                    READWRITE(BLSEncoded(const_cast<CBLSLazySignature&>(obj.bestCLSignature), BLSScheme::Basic));
                } else {
                    std::array<uint8_t, CBLSSignature::SerSize> no_signature{};
                    READWRITE(no_signature);
                }
                READWRITE(obj.creditPoolBalance);
                if (obj.nVersion >= Version::MERKLE_ROOT_ASSETUNLOCKS) {
                    READWRITE(obj.merkleRootAssetUnlocks);
                    if (obj.nVersion >= Version::BLOCK_SIZE_STATE && BlockSizeFieldsExist()) {
                        READWRITE(obj.blockSizeControl, obj.blockSizeBuffer, obj.blockSizeCounted);
                    }
                }
                // On a network without BLS24-509 there is no version 6: what follows the fields
                // before it is left unread, which fails the payload as it always did
                if (bls24::Enabled() && obj.nVersion >= Version::CLSIG_SCHEME) {
                    uint8_t scheme{CL_SCHEME_BLS12_381};
                    std::vector<uint8_t> proof;
                    SER_WRITE(obj, obj.GetChainLockProof(scheme, proof));
                    READWRITE(scheme, LIMITED_VECTOR(proof, MAX_CL_PROOF_SIZE));
                    SER_READ(obj, obj.SetChainLockProof(scheme, proof));
                    READWRITE(obj.bls24SwitchHeight);
                }
            }
        }

    }

    //! The scheme of the best ChainLock, as written after the fields of version 5
    static constexpr uint8_t CL_SCHEME_BLS12_381{0};
    static constexpr uint8_t CL_SCHEME_BLS24_509{1};
    //! No scheme known here has a proof longer than a signature of BLS12-381
    static constexpr size_t MAX_CL_PROOF_SIZE{96};

    //! What version 6 writes for the ChainLock held in bestCLSignature: scheme 0 and no proof for
    //! one of BLS12-381 or none at all, scheme 1 and the 64 bytes for one of BLS24-509.
    void GetChainLockProof(uint8_t& scheme, std::vector<uint8_t>& proof) const;
    //! Takes what version 6 read into bestCLSignature. Fails the read on a scheme that is not
    //! known, on a proof of the wrong size and on a proof next to a signature of BLS12-381.
    void SetChainLockProof(uint8_t scheme, const std::vector<uint8_t>& proof);

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    std::string ToString() const;

    [[nodiscard]] UniValue ToJson() const;
};

// Defined here and not in cbtx.cpp: the serialization above is instantiated in libraries that do not
// link the node's code (dash-tx, dash-wallet).
inline void CCbTx::GetChainLockProof(uint8_t& scheme, std::vector<uint8_t>& proof) const
{
    proof.clear();
    scheme = CL_SCHEME_BLS12_381;
    if (bestCLSignature.NativeScheme() == BLSScheme::Bls24) {
        scheme = CL_SCHEME_BLS24_509;
        VectorWriter{proof, 0, BLSEncoded(bestCLSignature, BLSScheme::Bls24)};
    }
}

inline void CCbTx::SetChainLockProof(uint8_t scheme, const std::vector<uint8_t>& proof)
{
    switch (scheme) {
    case CL_SCHEME_BLS12_381:
        if (!proof.empty()) throw std::ios_base::failure("ChainLock proof with a scheme that has none");
        return;
    case CL_SCHEME_BLS24_509: {
        if (proof.size() != CBLSSignature::SizeFor(BLSScheme::Bls24)) {
            throw std::ios_base::failure("ChainLock proof of the wrong size");
        }
        if (bestCLSignature != CBLSLazySignature()) {
            throw std::ios_base::failure("two ChainLocks in one coinbase");
        }
        // Zeros would read as no ChainLock, which is what scheme 0 says
        if (std::ranges::all_of(proof, [](uint8_t b) { return b == 0; })) {
            throw std::ios_base::failure("empty ChainLock proof");
        }
        SpanReader reader{proof};
        bestCLSignature.Unserialize(reader, BLSScheme::Bls24);
        return;
    }
    }
    throw std::ios_base::failure("unknown ChainLock scheme");
}
template<> struct is_serializable_enum<CCbTx::Version> : std::true_type {};

inline bool CCbTx::BlockSizeFieldsExist() { return Params().GetConsensus().AdaptiveBlockSizeCanActivate(); }

bool CheckCbTx(const CCbTx& cbTx, const CBlockIndex* pindexPrev, bool is_v24_active, bool is_adaptive_blocksize_active,
               TxValidationState& state, bool is_bls24_active = false);

bool CalcCbTxMerkleRootQuorums(const CBlock& block, const CBlockIndex* pindexPrev,
                               const llmq::CQuorumBlockProcessor& quorum_block_processor, uint256& merkleRootRet,
                               BlockValidationState& state);
uint256 CalcCbTxMerkleRootAssetUnlocks(const CBlock& block);
/** What CCbTx::blockSizeCounted of the block's coinbase has to be */
uint64_t CalcBlockSizeCounted(const CBlock& block);

/** Decode a coinbase's CbTx payload; nothing may follow it. The ChainLock
 *  signature is decoded on first use, as in block validation. */
std::optional<CCbTx> DecodeCbTxPayload(const CTransaction& tx);
std::optional<std::pair<CBLSSignature, uint32_t>> GetNonNullCoinbaseChainlock(const node::BlockManager& blockman, const CBlockIndex* pindex);
std::optional<std::pair<CBLSSignature, uint32_t>> GetNonNullCoinbaseChainlock(const CBlock& block, int32_t height);

#endif // BITCOIN_EVO_CBTX_H
