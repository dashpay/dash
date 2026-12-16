// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/signhash.h>

#include <hash.h>
#include <llmq/params.h> // IWYU pragma: keep
#include <uint256.h>

namespace llmq {

SignHash::SignHash(Consensus::LLMQType llmqType, const uint256& quorumHash, const uint256& id, const uint256& msgHash)
{
    HashWriter h{};
    h << llmqType;
    h << quorumHash;
    h << id;
    h << msgHash;
    m_hash = h.GetHash();
}

} // namespace llmq
