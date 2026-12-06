// Copyright (c) 2021-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_RPC_SERVER_UTIL_H
#define BITCOIN_RPC_SERVER_UTIL_H

#include <context.h>

#include <optional>
#include <string_view>

class AddrMan;
class ArgsManager;
class CBlockPolicyEstimator;
class CConnman;
class CTxMemPool;
class BaseIndex;
class ChainstateManager;
class EvoChainState;
class PeerManager;
class BanMan;
struct LLMQContext;
namespace llmq {
class CInstantSendManager;
} // namespace llmq
namespace node {
struct NodeContext;
} // namespace node
namespace interfaces {
class Mining;
} // namespace interfaces

node::NodeContext& EnsureAnyNodeContext(const CoreContext& context);
CTxMemPool& EnsureMemPool(const node::NodeContext& node);
CTxMemPool& EnsureAnyMemPool(const CoreContext& context);
BanMan& EnsureBanman(const node::NodeContext& node);
BanMan& EnsureAnyBanman(const CoreContext& context);
ArgsManager& EnsureArgsman(const node::NodeContext& node);
ArgsManager& EnsureAnyArgsman(const CoreContext& context);
ChainstateManager& EnsureChainman(const node::NodeContext& node);
ChainstateManager& EnsureAnyChainman(const CoreContext& context);
CBlockPolicyEstimator& EnsureFeeEstimator(const node::NodeContext& node);
CBlockPolicyEstimator& EnsureAnyFeeEstimator(const CoreContext& context);
LLMQContext& EnsureLLMQContext(const node::NodeContext& node);
//! The active chainstate's Evo state.
EvoChainState& EnsureActiveEvo(const node::NodeContext& node);
//! Refuse `what` while an unvalidated snapshot chainstate is active, unless
//! it concerns a `height` above the snapshot base: until background
//! validation completes, this node has no Evo history at or below the base.
void EnsureEvoHistoryAvailable(const ChainstateManager& chainman, std::string_view what,
                               std::optional<int> height = std::nullopt);
//! While a snapshot chainstate is in use, refuse a query on `index` unless the
//! index covers the active tip: until background validation completes and the
//! index is rebound, it follows the background chainstate instead.
void EnsureIndexCoversActiveChain(const ChainstateManager& chainman, const BaseIndex& index, std::string_view name);
LLMQContext& EnsureAnyLLMQContext(const CoreContext& context);
llmq::CInstantSendManager& EnsureInstantSendManager(const node::NodeContext& node);
CConnman& EnsureConnman(const node::NodeContext& node);
interfaces::Mining& EnsureMining(const node::NodeContext& node);
PeerManager& EnsurePeerman(const node::NodeContext& node);
AddrMan& EnsureAddrman(const node::NodeContext& node);
AddrMan& EnsureAnyAddrman(const CoreContext& context);

#endif // BITCOIN_RPC_SERVER_UTIL_H
