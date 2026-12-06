// Copyright (c) 2017-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_CBTX_H
#define BITCOIN_EVO_CBTX_H

#include <bls/bls.h>

#include <chainparams.h>
#include <primitives/transaction.h>

#include <univalue.h>

#include <optional>
#include <string>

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
    [[nodiscard]] bool HasBlockSizeState() const { return nVersion >= Version::BLOCK_SIZE_STATE && BlockSizeFieldsExist(); }

    SERIALIZE_METHODS(CCbTx, obj)
    {
        READWRITE(obj.nVersion, obj.nHeight, obj.merkleRootMNList);

        if (obj.nVersion >= Version::MERKLE_ROOT_QUORUMS) {
            READWRITE(obj.merkleRootQuorums);
            if (obj.nVersion >= Version::CLSIG_AND_BALANCE) {
                READWRITE(COMPACTSIZE(obj.bestCLHeightDiff));
                READWRITE(obj.bestCLSignature);
                READWRITE(obj.creditPoolBalance);
                if (obj.nVersion >= Version::MERKLE_ROOT_ASSETUNLOCKS) {
                    READWRITE(obj.merkleRootAssetUnlocks);
                    if (obj.nVersion >= Version::BLOCK_SIZE_STATE && BlockSizeFieldsExist()) {
                        READWRITE(obj.blockSizeControl, obj.blockSizeBuffer, obj.blockSizeCounted);
                    }
                }
            }
        }

    }

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    std::string ToString() const;

    [[nodiscard]] UniValue ToJson() const;
};
template<> struct is_serializable_enum<CCbTx::Version> : std::true_type {};

inline bool CCbTx::BlockSizeFieldsExist() { return Params().GetConsensus().AdaptiveBlockSizeCanActivate(); }

bool CheckCbTx(const CCbTx& cbTx, const CBlockIndex* pindexPrev, bool is_v24_active, bool is_adaptive_blocksize_active,
               TxValidationState& state);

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
