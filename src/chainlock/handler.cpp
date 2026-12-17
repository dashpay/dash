// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainlock/handler.h>

#include <bls/bls.h>
#include <cachemap.h>
#include <chain.h>
#include <chainlock/chainlock.h>
#include <chainlock/clsig.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <evo/cbtx.h>
#include <evo/snapshot_types.h>
#include <evo/specialtx.h>
#include <gsl/pointers.h>
#include <hash.h>
#include <kernel/chain.h>
#include <limitedmap.h>
#include <llmq/quorumsman.h>
#include <logging.h>
#include <masternode/sync.h>
#include <msg_result.h>
#include <net_types.h>
#include <node/blockstorage.h>
#include <node/interface_ui.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <saltedhasher.h>
#include <scheduler.h>
#include <stats/client.h>
#include <sync.h>
#include <txmempool.h>
#include <uint256.h>
#include <util/std23.h>
#include <util/thread.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

#include <assert.h>
#include <compare>
#include <list>
#include <optional>
#include <ratio>
#include <string>
#include <unordered_set>
#include <utility>

// Forward declaration to break dependency over node/transaction.h
namespace node {
CTransactionRef GetTransaction(const CBlockIndex* const block_index, const CTxMemPool* const mempool,
                               const uint256& hash, uint256& hashBlock, const BlockManager& blockman);
} // namespace node

using node::GetTransaction;

namespace {
static constexpr auto CLEANUP_SEEN_TIMEOUT{24h};
//! How long to wait for islocks until we consider a block with non-islocked TXs to be safe to sign
static constexpr auto WAIT_FOR_ISLOCK_TIMEOUT{10min};
} // anonymous namespace

namespace chainlock {
struct ChainlockHandler::PendingChainLock {
    const ChainLockSig clsig;
    const std::chrono::seconds received;
    const CBlockIndex* failed_start{nullptr};
};

ChainlockHandler::ChainlockHandler(chainlock::Chainlocks& chainlocks, ChainstateManager& chainman, CTxMemPool& _mempool,
                                   const CMasternodeSync& mn_sync) :
    m_chainlocks{chainlocks},
    m_chainman{chainman},
    mempool{_mempool},
    m_mn_sync{mn_sync},
    scheduler{std::make_unique<CScheduler>()},
    scheduler_thread{
        std::make_unique<std::thread>(std::thread(util::TraceThread, "cl-schdlr", [&] { scheduler->serviceQueue(); }))},
    seenChainLocks{SEEN_CHAINLOCKS_CUTOFF_SIZE, SEEN_CHAINLOCKS_MAX_SIZE}
{
}

ChainlockHandler::~ChainlockHandler()
{
    Stop();
}

void ChainlockHandler::Start()
{
    scheduler->scheduleEvery(
        [&]() {
            CheckActiveState();
            EnforceBestChainLock();
            Cleanup();
        },
        std::chrono::seconds{5});
}

void ChainlockHandler::Stop()
{
    scheduler->stop();
    if (scheduler_thread->joinable()) {
        scheduler_thread->join();
    }
}

bool ChainlockHandler::AlreadyHave(const CInv& inv) const
{
    {
        LOCK(cs);
        if (seenChainLocks.count(inv.hash) != 0 || pendingChainLocks.HasKey(inv.hash)) {
            return true;
        }
    }

    chainlock::ChainLockSig clsig;
    return m_chainlocks.GetChainLockByHash(inv.hash, clsig);
}

size_t ChainlockHandler::SeenChainLockCacheSizeForTesting() const
{
    LOCK(cs);
    return seenChainLocks.size();
}

static bool CheckChainLockSignature(NodeId from, const ChainLockSig& clsig, const llmq::CQuorumManager& qman,
                                    const CBlockIndex* start)
{
    const auto status = chainlock::VerifyChainLock(Params().GetConsensus(), qman, clsig, start);
    if (status == llmq::VerifyRecSigStatus::Valid) return true;
    LogPrint(BCLog::CHAINLOCKS, "%s -- invalid CLSIG (%s), status=%d peer=%d\n", __func__, clsig.ToString(),
             std23::to_underlying(status), from);
    return false;
}

void ChainlockHandler::ForgetFailedSigningStart(const CBlockIndex* pindex)
{
    // A retry can read the replacement branch's quorum index before this disconnect is delivered.
    LOCK(cs);
    for (const auto& [hash, pending] : pendingChainLocks.GetItemList()) {
        if (pending->failed_start == pindex) pending->failed_start = nullptr;
    }
}

MessageProcessingResult ChainlockHandler::ProcessPendingChainLocks(const llmq::CQuorumManager& qman)
{
    if (!m_chainlocks.IsEnabled()) return {};

    struct Retry {
        uint256 hash;
        std::shared_ptr<PendingChainLock> pending;
        const CBlockIndex* start;
    };
    std::vector<Retry> ready;
    {
        LOCK(::cs_main);
        LOCK(cs);
        const auto best_height = m_chainlocks.GetBestChainLockHeight();
        for (const auto& [hash, pending] : pendingChainLocks.GetItemList()) {
            const int height = pending->clsig.getHeight();
            const auto* start = llmq::SelectQuorumForSigningStartBlock(m_chainman.ActiveChain(), height);
            if (height <= best_height || (start && start != pending->failed_start)) {
                ready.push_back({hash, pending, start});
            }
        }
    }

    if (ready.empty()) return {};
    CheckActiveState();
    MessageProcessingResult result;
    for (const auto& [hash, pending, start] : ready) {
        const auto& clsig = pending->clsig;
        try {
            if (clsig.getHeight() > m_chainlocks.GetBestChainLockHeight()) {
                if (!start) continue;
                if (!CheckChainLockSignature(/*from=*/-1, clsig, qman, start)) {
                    // A reorg can change the signing quorum even at the same height.
                    LOCK(cs);
                    pending->failed_start = start;
                    continue;
                }
                const auto retry = ApplyChainLock(/*from=*/-1, clsig, hash);
                result.m_inventory.insert(result.m_inventory.end(), retry.m_inventory.begin(), retry.m_inventory.end());
            }
        } catch (const evo::LocalStateError& e) {
            LogPrint(BCLog::CHAINLOCKS, "ChainlockHandler::%s -- pending CLSIG (%s) retry skipped: %s\n", __func__,
                     clsig.ToString(), e.what());
            continue;
        }
        LOCK(cs);
        pendingChainLocks.Erase(hash);
        seenChainLocks.insert({hash, GetTime<std::chrono::seconds>()});
    }
    return result;
}

void ChainlockHandler::UpdateTxFirstSeenMap(const Uint256HashSet& tx, const int64_t& time)
{
    AssertLockNotHeld(cs);
    LOCK(cs);
    for (const auto& txid : tx) {
        txFirstSeenTime.emplace(txid, time);
    }
}

MessageProcessingResult ChainlockHandler::ProcessCoinbaseChainLock(const CBlock& block, const CBlockIndex* pindex,
                                                                   const llmq::CQuorumManager& qman)
{
    if (!m_mn_sync.IsBlockchainSynced() || !m_chainlocks.IsEnabled() || pindex == nullptr ||
        !DeploymentActiveAt(*pindex, Params().GetConsensus(), Consensus::DEPLOYMENT_V20) || block.vtx.empty()) {
        return {};
    }

    const auto cbtx = GetTxPayload<CCbTx>(*block.vtx.front(), /*assert_type=*/false);
    if (!cbtx || cbtx->nVersion < CCbTx::Version::CLSIG_AND_BALANCE || !cbtx->bestCLSignature.Get().IsValid()) {
        return {};
    }

    // The offset is relative to the containing block's parent. Check it before converting to a signed height.
    if (pindex->nHeight <= 0 || cbtx->bestCLHeightDiff >= static_cast<uint32_t>(pindex->nHeight)) {
        return {};
    }
    const int32_t height = pindex->nHeight - static_cast<int32_t>(cbtx->bestCLHeightDiff) - 1;
    if (height <= m_chainlocks.GetBestChainLockHeight()) {
        return {};
    }
    const auto* ancestor = pindex->GetAncestor(height);
    if (ancestor == nullptr) {
        return {};
    }
    const ChainLockSig clsig{height, ancestor->GetBlockHash(), cbtx->bestCLSignature.Get()};
    return ProcessNewChainLock(/*from=*/-1, clsig, qman, ::SerializeHash(clsig));
}

MessageProcessingResult ChainlockHandler::ProcessNewChainLock(const NodeId from, const chainlock::ChainLockSig& clsig,
                                                              const llmq::CQuorumManager& qman, const uint256& hash)
{
    CheckActiveState();

    {
        LOCK(cs);
        if (seenChainLocks.count(hash) != 0 || pendingChainLocks.HasKey(hash)) {
            return {};
        }
        seenChainLocks.insert({hash, GetTime<std::chrono::seconds>()});

        // Height is checked twice: preliminary (for optimization) and inside
        // UpdateBestChainlock, as this mutex is not kept during validation.
        if (clsig.getHeight() <= m_chainlocks.GetBestChainLockHeight()) {
            // Remember the hash so AlreadyHave() suppresses repeated requests
            // for stale CLSIG announcements.
            return {};
        }
    }

    const CBlockIndex* pindex_start;
    {
        LOCK(::cs_main);
        pindex_start = llmq::SelectQuorumForSigningStartBlock(m_chainman.ActiveChain(), clsig.getHeight());
        if (clsig.getHeight() > m_chainman.ActiveChain().Height() + llmq::SIGN_HEIGHT_OFFSET) {
            const CBlockIndex* header = m_chainman.m_blockman.LookupBlockIndex(clsig.getBlockHash());
            if (header && header->nHeight == clsig.getHeight() && !(header->nStatus & BLOCK_FAILED_MASK)) {
                // Keep cs_main until admission so the tip that makes this CLSIG verifiable cannot miss it.
                LogPrint(BCLog::CHAINLOCKS, "ChainlockHandler::%s -- CLSIG (%s) is ahead of our active chain, peer=%d\n",
                         __func__, clsig.ToString(), from);
                LOCK(cs);
                pendingChainLocks.Insert(hash, std::make_shared<PendingChainLock>(clsig, GetTime<std::chrono::seconds>()));
                seenChainLocks.erase(hash);
                return {};
            }
        }
    }
    if (!CheckChainLockSignature(from, clsig, qman, pindex_start)) {
        if (from != -1) return MisbehavingError{10};
        return {};
    }
    return ApplyChainLock(from, clsig, hash);
}

MessageProcessingResult ChainlockHandler::ApplyChainLock(const NodeId from, const ChainLockSig& clsig, const uint256& hash)
{
    const CBlockIndex* pindex = WITH_LOCK(::cs_main, return m_chainman.m_blockman.LookupBlockIndex(clsig.getBlockHash()));

    if (!m_chainlocks.UpdateBestChainlock(hash, clsig, pindex)) return {};

    if (pindex) {
        scheduler->scheduleFromNow(
            [&]() {
                CheckActiveState();
                EnforceBestChainLock();
            },
            std::chrono::seconds{0});

        LogPrint(BCLog::CHAINLOCKS, "ChainlockHandler::%s -- processed new CLSIG (%s), peer=%d\n", __func__,
                 clsig.ToString(), from);
    }
    const CInv clsig_inv(MSG_CLSIG, hash);
    return clsig_inv;
}

void ChainlockHandler::UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload)
{
    if (pindexNew == pindexFork) // blocks were disconnected without any new ones
        return;
    if (fInitialDownload) return;

    // TODO: reconsider removing scheduler from here, because UpdatedBlockTip is already async call from notification
    // scheduler don't call TrySignChainTip directly but instead let the scheduler call it. This way we ensure that
    // cs_main is never locked and TrySignChainTip is not called twice in parallel. Also avoids recursive calls due to
    // EnforceBestChainLock switching chains.
    // atomic[If tryLockChainTipScheduled is false, do (set it to true] and schedule signing).

    if (bool expected = false; tryLockChainTipScheduled.compare_exchange_strong(expected, true)) {
        scheduler->scheduleFromNow(
            [&]() {
                CheckActiveState();
                EnforceBestChainLock();
                Cleanup();
                tryLockChainTipScheduled = false;
            },
            std::chrono::seconds{0});
    }
}

void ChainlockHandler::CheckActiveState()
{
    bool oldIsEnabled = isEnabled;
    isEnabled = m_chainlocks.IsEnabled();

    if (!oldIsEnabled && isEnabled) {
        // On test chains (sporks are hardcoded active on mainnet), ChainLocks can be toggled via
        // SPORK_19_CHAINLOCKS_ENABLED. Clear any stale state left over from before it was disabled
        // so we do not enforce outdated ChainLocks when re-enabled.
        LOCK(cs);
        m_chainlocks.ResetChainlock();
        lastNotifyChainLockBlockIndex = nullptr;
    }
}

void ChainlockHandler::TransactionAddedToMempool(const NewMempoolTransactionInfo& tx_info, int64_t nAcceptTime, uint64_t)
{
    const CTransactionRef& tx = tx_info.info.m_tx;
    if (tx->IsCoinBase() || tx->vin.empty()) {
        return;
    }

    LOCK(cs);
    txFirstSeenTime.emplace(tx->GetHash(), nAcceptTime);
}

void ChainlockHandler::AcceptedBlockHeader(const CBlockIndex* pindexNew)
{
    m_chainlocks.AcceptedBlockHeader(pindexNew);
}

void ChainlockHandler::BlockConnected(ChainstateRole role, const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex)
{
    // Only the active chainstate's blocks concern this subscriber.
    if (role == ChainstateRole::BACKGROUND) {
        return;
    }
    if (!m_mn_sync.IsBlockchainSynced()) {
        return;
    }

    // We listen for BlockConnected so that we can collect all TX ids of all included TXs of newly received blocks
    int64_t curTime = GetTime<std::chrono::seconds>().count();
    {
        LOCK(cs);
        for (const auto& tx : pblock->vtx) {
            if (!tx->IsCoinBase() && !tx->vin.empty()) {
                txFirstSeenTime.emplace(tx->GetHash(), curTime);
            }
        }
    }
}

bool ChainlockHandler::IsTxSafeForMining(const uint256& txid) const
{
    auto tx_age{0s};
    {
        LOCK(cs);
        auto it = txFirstSeenTime.find(txid);
        if (it != txFirstSeenTime.end()) {
            tx_age = GetTime<std::chrono::seconds>() - it->second;
        }
    }

    return tx_age >= WAIT_FOR_ISLOCK_TIMEOUT;
}

// WARNING: cs_main and cs should not be held!
// This should also not be called from validation signals, as this might result in recursive calls
void ChainlockHandler::EnforceBestChainLock()
{
    if (!isEnabled) {
        return;
    }

    AssertLockNotHeld(cs);
    AssertLockNotHeld(cs_main);


    auto [clsig, currentBestChainLockBlockIndex] = m_chainlocks.GetBestChainlockWithPindex();
    if (currentBestChainLockBlockIndex == nullptr) {
        // we don't have the header/block, so we can't do anything right now
        return;
    }

    BlockValidationState dummy_state;

    // Go backwards through the chain referenced by clsig until we find a block that is part of the main chain.
    // For each of these blocks, check if there are children that are NOT part of the chain referenced by clsig
    // and mark all of them as conflicting.
    LogPrint(BCLog::CHAINLOCKS, "ChainlockHandler::%s -- enforcing block %s via CLSIG (%s)\n", __func__,
             currentBestChainLockBlockIndex->GetBlockHash().ToString(), clsig.ToString());
    m_chainman.ActiveChainstate().EnforceBlock(dummy_state, currentBestChainLockBlockIndex);
    if (dummy_state.IsError()) return;

    if (/*activateNeeded =*/WITH_LOCK(::cs_main, return m_chainman.ActiveTip()->GetAncestor(
                                                     currentBestChainLockBlockIndex->nHeight)) !=
        currentBestChainLockBlockIndex) {
        if (!m_chainman.ActiveChainstate().ActivateBestChain(dummy_state)) {
            LogPrintf("ChainlockHandler::%s -- ActivateBestChain failed: %s\n", __func__, dummy_state.ToString());
            return;
        }
        LOCK(::cs_main);
        if (m_chainman.ActiveTip()->GetAncestor(currentBestChainLockBlockIndex->nHeight) != currentBestChainLockBlockIndex) {
            return;
        }
    }

    {
        LOCK(cs);
        if (lastNotifyChainLockBlockIndex == currentBestChainLockBlockIndex) return;
        lastNotifyChainLockBlockIndex = currentBestChainLockBlockIndex;
    }

    if (m_chainman.m_options.signals) {
        m_chainman.m_options.signals->NotifyChainLock(currentBestChainLockBlockIndex, std::make_shared<chainlock::ChainLockSig>(clsig),
                                                      clsig.ToString());
    }
    uiInterface.NotifyChainLock(clsig.getBlockHash().ToString(), clsig.getHeight());
    ::g_stats_client->gauge("chainlocks.blockHeight", clsig.getHeight(), 1.0f);
}

void ChainlockHandler::CleanupFromSigner(const std::vector<std::shared_ptr<Uint256HashSet>>& cleanup_txes)
{
    LOCK(cs);
    for (const auto& tx : cleanup_txes) {
        for (const uint256& txid : *tx) {
            txFirstSeenTime.erase(txid);
        }
    }
}

void ChainlockHandler::Cleanup()
{
    constexpr auto CLEANUP_INTERVAL{30s};
    if (!m_mn_sync.IsBlockchainSynced()) {
        return;
    }

    if (!cleanupThrottler.TryCleanup(CLEANUP_INTERVAL)) {
        return;
    }

    const auto now = GetTime<std::chrono::seconds>();
    {
        LOCK(cs);
        for (auto it = seenChainLocks.begin(); it != seenChainLocks.end();) {
            if (now - it->second >= CLEANUP_SEEN_TIMEOUT) {
                const auto hash = it->first;
                ++it;
                seenChainLocks.erase(hash);
            } else {
                ++it;
            }
        }
        const auto& pending = pendingChainLocks.GetItemList();
        for (auto it = pending.begin(); it != pending.end();) {
            const auto current = it++;
            if (now - current->value->received >= CLEANUP_SEEN_TIMEOUT) {
                pendingChainLocks.Erase(current->key);
            }
        }
    }

    LOCK(::cs_main);
    LOCK2(mempool.cs, cs); // need mempool.cs due to GetTransaction calls
    for (auto it = txFirstSeenTime.begin(); it != txFirstSeenTime.end();) {
        uint256 hashBlock;
        if (auto tx = GetTransaction(nullptr, &mempool, it->first, hashBlock, m_chainman.m_blockman); !tx) {
            // tx has vanished, probably due to conflicts
            it = txFirstSeenTime.erase(it);
        } else if (!hashBlock.IsNull()) {
            const auto* pindex = m_chainman.m_blockman.LookupBlockIndex(hashBlock);
            assert(pindex); // GetTransaction gave us that hashBlock, it should resolve to a valid block index
            if (m_chainman.ActiveTip()->GetAncestor(pindex->nHeight) == pindex &&
                m_chainman.ActiveChain().Height() - pindex->nHeight > chainlock::TX_CONFIRM_THRESHOLD) {
                // tx is sufficiently deep, we can stop tracking it
                it = txFirstSeenTime.erase(it);
            } else {
                ++it;
            }
        } else {
            ++it;
        }
    }
}

} // namespace chainlock
