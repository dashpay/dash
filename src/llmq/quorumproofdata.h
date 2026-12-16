// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#ifndef BITCOIN_LLMQ_QUORUMPROOFDATA_H
#define BITCOIN_LLMQ_QUORUMPROOFDATA_H
#include <primitives/block.h>
#include <serialize.h>
#include <uint256.h>
#include <vector>

#include <stddef.h>
#include <stdint.h>

namespace llmq {

inline constexpr size_t MAX_PROOF_BYTES = 1024 * 1024;
inline constexpr size_t MAX_PROOF_CERTIFICATES = 4096;
inline constexpr size_t MAX_PROOF_HEADERS = 4096;
//! Most siblings in a Merkle path, and so the most leaves its tree may have: enough for the
//! transactions of a block at the largest block size ceiling a chain may configure
inline constexpr size_t MAX_PROOF_PATH_SIBLINGS = 18;
inline constexpr uint32_t MAX_PROOF_PATH_LEAVES = uint32_t{1} << MAX_PROOF_PATH_SIBLINGS;
struct ProofMerklePath {
    uint32_t index{0};
    uint32_t count{0};
    std::vector<uint256> siblings;
    SERIALIZE_METHODS(ProofMerklePath, obj) { READWRITE(obj.index, obj.count, obj.siblings); }
    bool Verify(uint256 leaf, const uint256& root) const;
    static ProofMerklePath Build(const std::vector<uint256>& leaves, uint32_t index);
};

struct ProofTransaction {
    std::vector<unsigned char> transaction;
    ProofMerklePath path;
    SERIALIZE_METHODS(ProofTransaction, obj) { READWRITE(obj.transaction, obj.path); }
    bool Verify(const CBlockHeader& header) const;
    static ProofTransaction Build(const CBlock& block, uint32_t index);
};
} // namespace llmq
#endif // BITCOIN_LLMQ_QUORUMPROOFDATA_H
