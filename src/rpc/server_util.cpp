// Copyright (c) 2021-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <common/args.h>
#include <rpc/server_util.h>

#include <banman.h>
#include <index/base.h>
#include <net_processing.h>
#include <node/context.h>
#include <policy/fees.h>
#include <rpc/protocol.h>
#include <rpc/request.h>
#include <tinyformat.h>
#include <txmempool.h>
#include <util/any.h>
#include <util/check.h>
#include <validation.h>

#ifdef ENABLE_WALLET
#include <wallet/context.h>
#endif // ENABLE_WALLET

#include <any>

using node::NodeContext;
#ifdef ENABLE_WALLET
using wallet::WalletContext;
#endif // ENABLE_WALLET

NodeContext& EnsureAnyNodeContext(const CoreContext& context)
{
    auto* const node_context = GetContext<NodeContext>(context);
    if (node_context) {
        return *node_context;
    }
#ifdef ENABLE_WALLET
    // We're now going to try our luck with WalletContext on the off chance
    // we're being called by a wallet RPC that's trying to access NodeContext
    // See comment on WalletContext::node_context for more information.
    // TODO: Find a solution that removes the need for this workaround
    auto* const wallet_context = GetContext<WalletContext>(context);
    if (wallet_context && wallet_context->node_context) {
        return *wallet_context->node_context;
    }
#endif // ENABLE_WALLET
    throw JSONRPCError(RPC_INTERNAL_ERROR, "Node context not found");
}

CTxMemPool& EnsureMemPool(const NodeContext& node)
{
    if (!node.mempool) {
        throw JSONRPCError(RPC_CLIENT_MEMPOOL_DISABLED, "Mempool disabled or instance not found");
    }
    return *node.mempool;
}

CTxMemPool& EnsureAnyMemPool(const CoreContext& context)
{
    return EnsureMemPool(EnsureAnyNodeContext(context));
}


BanMan& EnsureBanman(const NodeContext& node)
{
    if (!node.banman) {
        throw JSONRPCError(RPC_DATABASE_ERROR, "Error: Ban database not loaded");
    }
    return *node.banman;
}

BanMan& EnsureAnyBanman(const CoreContext& context)
{
    return EnsureBanman(EnsureAnyNodeContext(context));
}

ArgsManager& EnsureArgsman(const NodeContext& node)
{
    if (!node.args) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Node args not found");
    }
    return *node.args;
}

ArgsManager& EnsureAnyArgsman(const CoreContext& context)
{
    return EnsureArgsman(EnsureAnyNodeContext(context));
}

ChainstateManager& EnsureChainman(const NodeContext& node)
{
    if (!node.chainman) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Node chainman not found");
    }
    return *node.chainman;
}

ChainstateManager& EnsureAnyChainman(const CoreContext& context)
{
    return EnsureChainman(EnsureAnyNodeContext(context));
}

CBlockPolicyEstimator& EnsureFeeEstimator(const NodeContext& node)
{
    if (!node.fee_estimator) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Fee estimation disabled");
    }
    return *node.fee_estimator;
}

CBlockPolicyEstimator& EnsureAnyFeeEstimator(const CoreContext& context)
{
    return EnsureFeeEstimator(EnsureAnyNodeContext(context));
}

LLMQContext& EnsureLLMQContext(const NodeContext& node)
{
    if (!node.llmq_ctx) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Node LLMQ context not found");
    }
    return *node.llmq_ctx;
}

EvoChainState& EnsureActiveEvo(const NodeContext& node)
{
    EvoChainState* const evo{EnsureChainman(node).ActiveEvoIfLoaded()};
    if (!evo) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Node Evo state not found");
    }
    return *evo;
}

void EnsureEvoHistoryAvailable(const ChainstateManager& chainman, std::string_view what, std::optional<int> height)
{
    LOCK(::cs_main);
    if (!chainman.IsSnapshotActiveAndUnvalidated()) return;
    const CBlockIndex* base{CHECK_NONFATAL(chainman.m_blockman.LookupBlockIndex(*CHECK_NONFATAL(chainman.SnapshotBlockhash())))};
    if (height && *height > base->nHeight) return;
    throw JSONRPCError(RPC_MISC_ERROR,
                       strprintf("%s is unavailable until assumeutxo background validation completes", what));
}

void EnsureIndexCoversActiveChain(const ChainstateManager& chainman, const BaseIndex& index, std::string_view name)
{
    const IndexSummary summary{index.GetSummary()};
    LOCK(::cs_main);
    if (!chainman.IsSnapshotActive()) return;
    if (!chainman.IsSnapshotValidated()) {
        throw JSONRPCError(RPC_MISC_ERROR,
                           strprintf("%s is unavailable until assumeutxo background validation completes", name));
    }
    const CBlockIndex* tip{chainman.ActiveChain().Tip()};
    const CBlockIndex* best{chainman.m_blockman.LookupBlockIndex(summary.best_block_hash)};
    if (tip && (!best || best->GetAncestor(tip->nHeight) != tip)) {
        throw JSONRPCError(RPC_MISC_ERROR, strprintf("%s is syncing. Current height: %d", name, summary.best_block_height));
    }
}

LLMQContext& EnsureAnyLLMQContext(const CoreContext& context)
{
    return EnsureLLMQContext(EnsureAnyNodeContext(context));
}

llmq::CInstantSendManager& EnsureInstantSendManager(const NodeContext& node)
{
    if (!node.isman) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Node InstantSend manager not found");
    }
    return *node.isman;
}

CConnman& EnsureConnman(const NodeContext& node)
{
    if (!node.connman) {
        throw JSONRPCError(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");
    }
    return *node.connman;
}

interfaces::Mining& EnsureMining(const NodeContext& node)
{
    if (!node.mining) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Node miner not found");
    }
    return *node.mining;
}

PeerManager& EnsurePeerman(const NodeContext& node)
{
    if (!node.peerman) {
        throw JSONRPCError(RPC_CLIENT_P2P_DISABLED, "Error: Peer-to-peer functionality missing or disabled");
    }
    return *node.peerman;
}

AddrMan& EnsureAddrman(const NodeContext& node)
{
    if (!node.addrman) {
        throw JSONRPCError(RPC_CLIENT_P2P_DISABLED, "Error: Address manager functionality missing or disabled");
    }
    return *node.addrman;
}

AddrMan& EnsureAnyAddrman(const CoreContext& context)
{
    return EnsureAddrman(EnsureAnyNodeContext(context));
}
