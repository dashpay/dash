// Copyright (c) 2017-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_SMLDIFF_H
#define BITCOIN_EVO_SMLDIFF_H

#include <bls/bls.h>
#include <evo/simplifiedmns.h>
#include <kernel/cs_main.h> // IWYU pragma: export
#include <llmq/commitment.h>
#include <merkleblock.h>
#include <node/protocol_version.h>
#include <primitives/transaction.h>
#include <protocol_ser_params.h>
#include <serialize.h>
#include <threadsafety.h>
#include <uint256.h>

#include <map>
#include <set>
#include <stdint.h>
#include <string>
#include <utility>
#include <vector>

class CBlockIndex;
class CDeterministicMNList;
class CDeterministicMNManager;
class UniValue;
class ChainstateManager;
namespace Consensus {
struct Params;
} // namespace Consensus
namespace node {
class BlockManager;
} // namespace node
struct RPCResult;

namespace llmq {
class CQuorumBlockProcessor;
class CQuorumManager;
} // namespace llmq

/// P2P messages

class CGetSimplifiedMNListDiff
{
public:
    uint256 baseBlockHash;
    uint256 blockHash;

    SERIALIZE_METHODS(CGetSimplifiedMNListDiff, obj) { READWRITE(obj.baseBlockHash, obj.blockHash); }
};

class CSimplifiedMNListDiff
{
public:
    static constexpr uint16_t CURRENT_VERSION = 1;

    uint256 baseBlockHash;
    uint256 blockHash;
    CPartialMerkleTree cbTxMerkleTree;
    CMutableTransaction cbTx;
    std::vector<uint256> deletedMNs;
    std::vector<CSimplifiedMNListEntry> mnList;
    uint16_t nVersion{CURRENT_VERSION};

    std::vector<std::pair<uint8_t, uint256>> deletedQuorums; // p<LLMQType, quorumHash>
    std::vector<llmq::CFinalCommitment> newQuorums;

    // Map of Chainlock Signature used for shuffling per set of quorums
    // The set of quorums is the set of indexes corresponding to entries in newQuorums
    std::map<CBLSSignature, std::set<uint16_t>> quorumsCLSigs;

    SERIALIZE_METHODS(CSimplifiedMNListDiff, obj)
    {
        const ProtocolSerParams& params = s.template GetParams<ProtocolSerParams>();
        const bool network{params.fmt == ProtocolSerParams::Format::Network};
        if (network && params.nVersion >= MNLISTDIFF_VERSION_ORDER) {
            READWRITE(obj.nVersion);
        }
        READWRITE(obj.baseBlockHash, obj.blockHash, obj.cbTxMerkleTree, obj.cbTx);
        if (network && params.nVersion >= BLS_SCHEME_PROTO_VERSION && params.nVersion < MNLISTDIFF_VERSION_ORDER) {
            READWRITE(obj.nVersion);
        }
        READWRITE(obj.deletedMNs, obj.mnList);
        READWRITE(obj.deletedQuorums, obj.newQuorums);
        if (network && params.nVersion >= MNLISTDIFF_CHAINLOCKS_PROTO_VERSION) {
            READWRITE(obj.quorumsCLSigs);
        }
    }

    CSimplifiedMNListDiff();
    ~CSimplifiedMNListDiff();

    bool BuildQuorumsDiff(const CBlockIndex* baseBlockIndex, const CBlockIndex* blockIndex,
                          const llmq::CQuorumBlockProcessor& quorum_block_processor);
    bool BuildQuorumChainlockInfo(const llmq::CQuorumManager& qman, const node::BlockManager& blockman,
                                  const CBlockIndex* blockIndex, const Consensus::Params& consensus_params);

    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    [[nodiscard]] UniValue ToJson(bool extended = false) const;
};

CSimplifiedMNListDiff BuildSimplifiedDiff(const CDeterministicMNList& from, const CDeterministicMNList& to,
                                          bool extended);

bool BuildSimplifiedMNListDiff(CDeterministicMNManager& dmnman, const ChainstateManager& chainman,
                               const llmq::CQuorumBlockProcessor& qblockman, const llmq::CQuorumManager& qman,
                               const uint256& baseBlockHash, const uint256& blockHash, CSimplifiedMNListDiff& mnListDiffRet,
                               std::string& errorRet, bool extended = false) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

/** Whether a serving failure is caused by this node not retaining the requested block data. */
bool IsBlockDataUnavailableError(const std::string& error);

#endif // BITCOIN_EVO_SMLDIFF_H
