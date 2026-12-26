// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/instantsend.h>

#include <chain.h>
#include <gsl/pointers.h>
#include <hash.h>
#include <instantsend/db.h>
#include <instantsend/lock.h>
#include <logging.h>
#include <net_types.h>
#include <node/blockstorage.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <saltedhasher.h>
#include <spork_values.h>
#include <stats/client.h>
#include <sync.h>
#include <uint256.h>
#include <unordered_lru_cache.h>
#include <util/hasher.h>
#include <util/time.h>

#include <algorithm>
#include <stdint.h>
#include <string>

class CBlock;

using node::fImporting;
using node::fReindex;

namespace llmq {
CInstantSendManager::CInstantSendManager(const SporkReader& sporkman, const util::DbWrapperParams& db_params) :
    db{db_params},
    spork_manager{sporkman}
{
}

CInstantSendManager::~CInstantSendManager() = default;

bool ShouldReportISLockTiming() { return g_stats_client->active() || LogAcceptDebug(BCLog::INSTANTSEND); }

namespace {
size_t EstimatePendingISLockBytes(const instantsend::InstantSendLock& islock)
{
    return sizeof(instantsend::InstantSendLock) + islock.inputs.size() * sizeof(COutPoint);
}
} // anonymous namespace

bool CInstantSendManager::EnqueueInstantSendLock(NodeId from, const uint256& hash,
                                                 std::shared_ptr<instantsend::InstantSendLock> islock)
{
    if (ShouldReportISLockTiming()) {
        auto time_diff = [&]() -> int64_t {
            LOCK(cs_timingsTxSeen);
            if (auto it = timingsTxSeen.find(islock->txid); it != timingsTxSeen.end()) {
                // This is the normal case where we received the TX before the islock
                auto diff = Ticks<std::chrono::milliseconds>(SteadyClock::now() - it->second);
                timingsTxSeen.erase(it);
                return diff;
            }
            // But if we received the islock and don't know when we got the tx, then say 0, to indicate we received the islock first.
            return 0;
        }();
        ::g_stats_client->timing("islock_ms", time_diff);
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, islock took %dms\n", __func__,
                 islock->txid.ToString(), time_diff);
    }

    LOCK(cs_pendingLocks);
    if (pendingInstantSendLocks.count(hash)) {
        return false;
    }
    const size_t lock_bytes = EstimatePendingISLockBytes(*islock);
    if (pendingInstantSendLocks.size() >= MAX_PENDING_INSTANTSEND_LOCKS ||
        m_pending_islocks_bytes + lock_bytes > MAX_PENDING_INSTANTSEND_LOCKS_BYTES) {
        // Drop instead of growing the queue without bound. A peer cannot pin
        // unbounded memory with unverified islocks; honest islocks are re-relayed.
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- pending islock queue full (count=%d, bytes=%d), dropping islock=%s peer=%d\n",
                 __func__, pendingInstantSendLocks.size(), m_pending_islocks_bytes, hash.ToString(), from);
        return false;
    }
    pendingInstantSendLocks.emplace(hash, instantsend::PendingISLockFromPeer{from, std::move(islock)});
    m_pending_islocks_bytes += lock_bytes;
    return true;
}

void CInstantSendManager::SetFetchPendingActive(bool active)
{
    LOCK(cs_pendingLocks);
    m_fetch_pending_active = active;
}

instantsend::PendingState CInstantSendManager::FetchPendingLocks()
{
    instantsend::PendingState ret;

    LOCK(cs_pendingLocks);
    if (!m_fetch_pending_active) return ret;
    // Process locks in bounded batches to avoid duplicate verification of recovered signatures which have been
    // verified by CSigningManager in parallel
    const size_t maxCount = 64;
    // The keys of the removed values are temporaily stored here to avoid invalidating an iterator
    std::vector<uint256> removed;
    removed.reserve(std::min(maxCount, pendingInstantSendLocks.size()));

    for (auto& [islockHash, pending] : pendingInstantSendLocks) {
        // Check if we've reached max count
        if (ret.m_pending_is.size() >= maxCount) {
            ret.m_pending_work = true;
            break;
        }
        m_pending_islocks_bytes -= std::min(m_pending_islocks_bytes, EstimatePendingISLockBytes(*pending.islock));
        ret.m_pending_is.push_back(instantsend::PendingISLockEntry{std::move(pending), islockHash});
        removed.emplace_back(islockHash);
    }

    for (const auto& islockHash : removed) {
        pendingInstantSendLocks.erase(islockHash);
    }

    return ret;
}

bool CInstantSendManager::PreVerifyIsLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock,
                                          NodeId from, bool upgrades_held) const
{
    if (db.KnownInstantSendLock(hash)) {
        return false;
    }

    if (const auto sameTxIsLock = db.GetInstantSendLockByTxid(islock->txid); sameTxIsLock && !upgrades_held) {
        // can happen, nothing to do
        return false;
    }
    for (const auto& in : islock->inputs) {
        const auto sameOutpointIsLock = db.GetInstantSendLockByInput(in);
        if (sameOutpointIsLock != nullptr && sameOutpointIsLock->txid != islock->txid) {
            // The lock we hold stays until a ChainLock decides between the two
            LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: conflicting outpoint in islock. input=%s, other islock=%s, peer=%d\n", __func__,
                      islock->txid.ToString(), hash.ToString(), in.ToStringShort(), ::SerializeHash(*sameOutpointIsLock).ToString(), from);
            return false;
        }
    }
    return true;
}

void CInstantSendManager::WriteNewISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock,
                                         std::optional<int> minedHeight)
{
    db.WriteNewInstantSendLock(hash, islock, GetTipHeight());
    if (minedHeight.has_value()) {
        db.WriteInstantSendLockMined(hash, *minedHeight);
    }
}

bool CInstantSendManager::AddPendingISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from)
{
    // put it in a separate pending map and try again later
    LOCK(cs_pendingLocks);
    if (pendingNoTxInstantSendLocks.contains(hash)) return true;
    if (pendingNoTxInstantSendLocks.size() >= MAX_PENDING_INSTANTSEND_LOCKS) {
        // Bound this queue too: a malicious quorum could otherwise mint valid islocks
        // for transactions that never arrive, growing it without limit.
        // Honest islocks are re-relayed, so dropping under flood is not fatal.
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- no-tx pending islock queue full (%d), dropping islock=%s peer=%d\n",
                 __func__, pendingNoTxInstantSendLocks.size(), hash.ToString(), from);
        return false;
    }
    pendingNoTxInstantSendLocks.try_emplace(hash, instantsend::PendingISLockFromPeer{from, islock});
    return true;
}

void CInstantSendManager::RemovePendingNoTxLock(const uint256& hash)
{
    LOCK(cs_pendingLocks);
    pendingNoTxInstantSendLocks.erase(hash);
}

void CInstantSendManager::DeferISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from)
{
    LOCK(cs_pendingLocks);
    if (deferredInstantSendLocks.size() >= MAX_PENDING_INSTANTSEND_LOCKS) return;
    deferredInstantSendLocks.try_emplace(hash, instantsend::PendingISLockFromPeer{from, islock});
}

void CInstantSendManager::RetryDeferredISLocks()
{
    LOCK(cs_pendingLocks);
    for (const auto& [hash, pending] : deferredInstantSendLocks) {
        auto [it, inserted] = pendingInstantSendLocks.try_emplace(hash, pending);
        if (inserted) m_pending_islocks_bytes += EstimatePendingISLockBytes(*pending.islock);
        it->second.verified = true;
    }
    deferredInstantSendLocks.clear();
}

void CInstantSendManager::TransactionIsRemoved(const CTransactionRef& tx)
{
    if (!instantsend::HasLockInputs(*tx)) {
        return;
    }

    WITH_LOCK(cs_timingsTxSeen, timingsTxSeen.erase(tx->GetHash()));
    // A lock does not depend on its transaction being in the mempool: it stays until the
    // transaction is confirmed or a conflicting one is ChainLocked
    if (GetInstantSendLockByTxid(tx->GetHash()) == nullptr) {
        RemoveNonLockedTx(tx->GetHash(), false, /*keepMined=*/!tx->IsPlatformTransfer());
    }
}

void CInstantSendManager::WriteBlockISLocks(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex)
{
    db.WriteBlockInstantSendLocks(pblock, pindex);
}

void CInstantSendManager::RemoveBlockISLocks(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex)
{
    db.RemoveBlockInstantSendLocks(pblock, pindex);
}

instantsend::InstantSendLockPtr CInstantSendManager::AttachISLockToTx(const CTransactionRef& tx)
{
    LOCK(cs_pendingLocks);
    // A lock signed again by a newer quorum may wait for the same transaction, so every one is attached
    instantsend::InstantSendLockPtr attached;
    for (auto it = pendingNoTxInstantSendLocks.begin(); it != pendingNoTxInstantSendLocks.end();) {
        if (it->second.islock->txid != tx->GetHash()) {
            ++it;
            continue;
        }

        // we received an islock earlier, let's put it back into pending and verify/lock
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, islock=%s\n", __func__,
                 tx->GetHash().ToString(), it->first.ToString());
        auto islock = it->second.islock;
        // A copy that a peer sent meanwhile may already be queued.
        auto [entry_it, inserted] = pendingInstantSendLocks.try_emplace(it->first, it->second);
        if (inserted) {
            m_pending_islocks_bytes += EstimatePendingISLockBytes(*islock);
        }
        entry_it->second.verified = true;
        it = pendingNoTxInstantSendLocks.erase(it);
        attached = std::move(islock);
    }
    return attached;
}

void CInstantSendManager::AddNonLockedTx(const CTransactionRef& tx, const CBlockIndex* pindexMined)
{
    {
        LOCK(cs_nonLocked);
        auto [it, did_insert] = nonLockedTxs.emplace(tx->GetHash(), NonLockedTxInfo());
        auto& nonLockedTxInfo = it->second;
        nonLockedTxInfo.pindexMined = pindexMined;

        if (did_insert) {
            nonLockedTxInfo.tx = tx;
            for (const auto& outpoint : instantsend::GetLockInputs(*tx)) {
                nonLockedTxs[outpoint.hash].children.emplace(tx->GetHash());
                nonLockedTxsByOutpoints.emplace(outpoint, tx->GetHash());
            }
        } else if (nonLockedTxInfo.tx == nullptr || nonLockedTxInfo.tx->GetWitnessHash() != tx->GetWitnessHash()) {
            // A re-signed instance of a version 2 asset unlock shares the txid and the lock
            // inputs of the tracked one. Retries must evaluate the fresh instance, or an expired
            // one would be re-checked forever once its replacement arrives while not yet lockable.
            nonLockedTxInfo.tx = tx;
        }
    }
    AttachISLockToTx(tx);
    if (ShouldReportISLockTiming()) {
        LOCK(cs_timingsTxSeen);
        // Only insert the time the first time we see the tx, as we sometimes try to resign
        timingsTxSeen.try_emplace(tx->GetHash(), SteadyClock::now());
    }

    LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, pindexMined=%s\n", __func__,
             tx->GetHash().ToString(), pindexMined ? pindexMined->GetBlockHash().ToString() : "");
}

void CInstantSendManager::RemoveNonLockedTx(const uint256& txid, bool retryChildren, bool keepMined)
{
    LOCK(cs_nonLocked);

    auto it = nonLockedTxs.find(txid);
    if (it == nonLockedTxs.end()) {
        return;
    }
    const auto& info = it->second;
    if (keepMined && info.pindexMined) {
        return;
    }

    size_t retryChildrenCount = 0;
    if (retryChildren) {
        // TX got locked, so we can retry locking children
        LOCK(cs_pendingRetry);
        for (const auto& childTxid : info.children) {
            pendingRetryTxs.emplace(childTxid);
            retryChildrenCount++;
        }
    }
    // don't try to lock it anymore
    WITH_LOCK(cs_pendingRetry, pendingRetryTxs.erase(txid));

    if (info.tx) {
        for (const auto& outpoint : instantsend::GetLockInputs(*info.tx)) {
            if (auto jt = nonLockedTxs.find(outpoint.hash); jt != nonLockedTxs.end()) {
                jt->second.children.erase(txid);
                if (!jt->second.tx && jt->second.children.empty()) {
                    nonLockedTxs.erase(jt);
                }
            }
            if (auto kt = nonLockedTxsByOutpoints.find(outpoint);
                kt != nonLockedTxsByOutpoints.end() && kt->second == txid) {
                nonLockedTxsByOutpoints.erase(kt);
            }
        }
    }

    nonLockedTxs.erase(it);
    // A tx that is no longer tracked won't be locked, so its seen time would never be consumed
    WITH_LOCK(cs_timingsTxSeen, timingsTxSeen.erase(txid));

    LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, retryChildren=%d, retryChildrenCount=%d\n",
             __func__, txid.ToString(), retryChildren, retryChildrenCount);
}

void CInstantSendManager::RetryUnminedAssetUnlocks()
{
    LOCK2(cs_nonLocked, cs_pendingRetry);
    for (const auto& [txid, info] : nonLockedTxs) {
        if (info.tx && !info.pindexMined && info.tx->IsPlatformTransfer()) {
            pendingRetryTxs.emplace(txid);
        }
    }
}

std::vector<CTransactionRef> CInstantSendManager::GetUnminedNonLockedTxs() const
{
    std::vector<CTransactionRef> txns;
    LOCK(cs_nonLocked);
    for (const auto& [_, info] : nonLockedTxs) {
        if (info.tx && !info.pindexMined) txns.push_back(info.tx);
    }
    return txns;
}

bool CInstantSendManager::IsMinedNonLocked(const uint256& txid) const
{
    LOCK(cs_nonLocked);
    const auto it{nonLockedTxs.find(txid)};
    return it != nonLockedTxs.end() && it->second.pindexMined != nullptr;
}

std::vector<const CBlockIndex*> CInstantSendManager::GetMinedSpendBlocks(const uint256& txid,
                                                                         const std::vector<COutPoint>& inputs) const
{
    std::vector<const CBlockIndex*> blocks;
    LOCK(cs_nonLocked);
    const auto add{[&](const uint256& spender) EXCLUSIVE_LOCKS_REQUIRED(cs_nonLocked) {
        const auto it{nonLockedTxs.find(spender)};
        if (it != nonLockedTxs.end() && it->second.pindexMined != nullptr) blocks.push_back(it->second.pindexMined);
    }};
    add(txid);
    for (const auto& in : inputs) {
        if (const auto it{nonLockedTxsByOutpoints.find(in)}; it != nonLockedTxsByOutpoints.end()) add(it->second);
    }
    return blocks;
}

void CInstantSendManager::RemovePendingRetry(const uint256& txid)
{
    WITH_LOCK(cs_pendingRetry, pendingRetryTxs.erase(txid));
}

std::vector<CTransactionRef> CInstantSendManager::PrepareTxToRetry()
{
    std::vector<CTransactionRef> txns{};

    LOCK2(cs_nonLocked, cs_pendingRetry);
    if (pendingRetryTxs.empty()) return txns;
    txns.reserve(pendingRetryTxs.size());
    for (auto it = pendingRetryTxs.begin(); it != pendingRetryTxs.end();) {
        const auto tx_it = nonLockedTxs.find(*it);
        const CTransactionRef tx = tx_it != nonLockedTxs.end() ? tx_it->second.tx : nullptr;
        if (tx) {
            txns.push_back(tx);
        }
        // Whether an asset unlock can be locked changes only with the tip, which re-queues it
        // (RetryUnminedAssetUnlocks), or with a re-signed instance, which is tried on arrival
        // (TransactionAddedToMempool). Handing it out once per trigger keeps the worker from
        // re-verifying its quorum signature and rebuilding the credit pool every iteration
        // while it stays unlockable.
        if (tx && tx->IsPlatformTransfer()) {
            it = pendingRetryTxs.erase(it);
        } else {
            ++it;
        }
    }
    return txns;
}

void CInstantSendManager::TryEmplacePendingLock(const uint256& hash, const NodeId id,
                                                const instantsend::InstantSendLockPtr& islock)
{
    if (db.KnownInstantSendLock(hash)) return;
    LOCK(cs_pendingLocks);
    if (auto [_, inserted] = pendingInstantSendLocks.try_emplace(hash, instantsend::PendingISLockFromPeer{id, islock}); inserted) {
        m_pending_islocks_bytes += EstimatePendingISLockBytes(*islock);
    }
}

std::unordered_map<const CBlockIndex*, Uint256HashMap<CTransactionRef>> CInstantSendManager::RetrieveISConflicts(
    const uint256& islockHash, const instantsend::InstantSendLock& islock)
{
    // Lets first collect all non-locked TXs which conflict with the given ISLOCK
    std::unordered_map<const CBlockIndex*, Uint256HashMap<CTransactionRef>> conflicts;
    {
        LOCK(cs_nonLocked);
        for (const auto& in : islock.inputs) {
            auto it = nonLockedTxsByOutpoints.find(in);
            if (it != nonLockedTxsByOutpoints.end()) {
                auto& conflictTxid = it->second;
                if (conflictTxid == islock.txid) {
                    continue;
                }
                auto jt = nonLockedTxs.find(conflictTxid);
                if (jt == nonLockedTxs.end()) {
                    continue;
                }
                auto& info = jt->second;
                if (!info.pindexMined || !info.tx) {
                    continue;
                }
                LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: mined TX %s with input %s and mined in block %s conflicts with islock\n", __func__,
                          islock.txid.ToString(), islockHash.ToString(), conflictTxid.ToString(), in.ToStringShort(), info.pindexMined->GetBlockHash().ToString());
                conflicts[info.pindexMined].emplace(conflictTxid, info.tx);
            }
        }
    }

    return conflicts;
}

bool CInstantSendManager::HasTxForLock(const uint256& islockHash) const
{
    LOCK(cs_pendingLocks);
    return pendingNoTxInstantSendLocks.find(islockHash) == pendingNoTxInstantSendLocks.end();
}

std::vector<uint256> CInstantSendManager::RemoveConflictingLock(const uint256& islockHash,
                                                                const instantsend::InstantSendLock& islock)
{
    LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: Removing ISLOCK and its chained children\n", __func__,
              islock.txid.ToString(), islockHash.ToString());
    const int tipHeight = GetTipHeight();

    std::vector<uint256> txids;
    for (const auto& [h, txid] : db.RemoveChainedInstantSendLocks(islockHash, islock, tipHeight)) {
        LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: removed (child) ISLOCK %s\n", __func__,
                  islock.txid.ToString(), islockHash.ToString(), h.ToString());
        txids.push_back(txid);
    }
    return txids;
}

bool CInstantSendManager::AlreadyHave(const CInv& inv) const
{
    if (!IsInstantSendEnabled()) {
        return true;
    }

    return WITH_LOCK(cs_pendingLocks, return pendingInstantSendLocks.count(inv.hash) != 0 ||
                                             pendingNoTxInstantSendLocks.count(inv.hash) != 0 ||
                                             deferredInstantSendLocks.count(inv.hash) != 0) ||
           db.KnownInstantSendLock(inv.hash);
}

bool CInstantSendManager::GetInstantSendLockByHash(const uint256& hash, instantsend::InstantSendLock& ret) const
{
    if (!IsInstantSendEnabled()) {
        return false;
    }

    auto islock = db.GetInstantSendLockByHash(hash);
    if (!islock) {
        LOCK(cs_pendingLocks);
        // A lock that is queued for its first verification is not served: it may turn out to be invalid.
        auto it = pendingInstantSendLocks.find(hash);
        if (it != pendingInstantSendLocks.end() && it->second.verified) {
            islock = it->second.islock;
        } else {
            auto itNoTx = pendingNoTxInstantSendLocks.find(hash);
            if (itNoTx != pendingNoTxInstantSendLocks.end()) {
                islock = itNoTx->second.islock;
            } else {
                return false;
            }
        }
    }
    ret = *islock;
    return true;
}

instantsend::InstantSendLockPtr CInstantSendManager::GetProcessedInstantSendLock(const uint256& hash) const
{
    if (auto islock = db.GetInstantSendLockByHash(hash)) return islock;
    LOCK(cs_pendingLocks);
    const auto it = pendingNoTxInstantSendLocks.find(hash);
    return it != pendingNoTxInstantSendLocks.end() ? it->second.islock : nullptr;
}

instantsend::InstantSendLockPtr CInstantSendManager::GetInstantSendLockByTxid(const uint256& txid) const
{
    if (!IsInstantSendEnabled()) {
        return nullptr;
    }

    return db.GetInstantSendLockByTxid(txid);
}

bool CInstantSendManager::IsLocked(const uint256& txHash) const
{
    if (!IsInstantSendEnabled()) {
        return false;
    }

    const uint256 islockHash{db.GetInstantSendLockHashByTxid(txHash)};
    return !islockHash.IsNull() && db.KnownInstantSendLock(islockHash);
}

bool CInstantSendManager::IsWaitingForTx(const uint256& txHash) const
{
    if (!IsInstantSendEnabled()) {
        return false;
    }

    LOCK(cs_pendingLocks);
    auto it = pendingNoTxInstantSendLocks.begin();
    while (it != pendingNoTxInstantSendLocks.end()) {
        if (it->second.islock->txid == txHash) {
            LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, islock=%s\n", __func__, txHash.ToString(),
                     it->first.ToString());
            return true;
        }
        ++it;
    }
    return false;
}

std::vector<std::pair<uint256, instantsend::InstantSendLockPtr>> CInstantSendManager::GetWaitingLocks(
    const uint256& txid) const
{
    std::vector<std::pair<uint256, instantsend::InstantSendLockPtr>> locks;
    if (!IsInstantSendEnabled()) return locks;
    LOCK(cs_pendingLocks);
    for (const auto& [hash, pending] : pendingNoTxInstantSendLocks) {
        if (pending.islock->txid == txid) locks.emplace_back(hash, pending.islock);
    }
    return locks;
}

instantsend::InstantSendLockPtr CInstantSendManager::GetConflictingLock(const CTransaction& tx,
                                                                        const std::optional<COutPoint>& claimed_collateral) const
{
    if (!IsInstantSendEnabled()) {
        return nullptr;
    }

    auto inputs{instantsend::GetLockInputs(tx)};
    if (claimed_collateral) inputs.push_back(*claimed_collateral);
    for (const auto& outpoint : inputs) {
        auto otherIsLock = db.GetInstantSendLockByInput(outpoint);
        if (!otherIsLock) {
            continue;
        }

        if (otherIsLock->txid != tx.GetHash()) {
            return otherIsLock;
        }
    }
    return nullptr;
}

size_t CInstantSendManager::GetInstantSendLockCount() const
{
    return db.GetInstantSendLockCount();
}

CInstantSendManager::Counts CInstantSendManager::GetCounts() const
{
    Counts ret;
    ret.m_verified = db.GetInstantSendLockCount();
    {
        LOCK(cs_pendingLocks);
        ret.m_unverified = pendingInstantSendLocks.size();
        ret.m_awaiting_tx = pendingNoTxInstantSendLocks.size();
    }
    {
        LOCK(cs_nonLocked);
        ret.m_unprotected_tx = nonLockedTxs.size();
    }
    return ret;
}

void CInstantSendManager::CacheBlockHeight(const CBlockIndex* const block_index) const
{
    LOCK(cs_height_cache);
    m_cached_block_heights.insert(block_index->GetBlockHash(), block_index->nHeight);
}

void CInstantSendManager::CacheDisconnectBlock(const CBlockIndex* pindexDisconnected)
{
    LOCK(cs_height_cache);
    m_cached_block_heights.erase(pindexDisconnected->GetBlockHash());
}

std::optional<int> CInstantSendManager::GetCachedHeight(const uint256& hash) const
{
    LOCK(cs_height_cache);

    int cached_height{0};
    if (m_cached_block_heights.get(hash, cached_height)) return cached_height;

    return std::nullopt;
}

void CInstantSendManager::CacheTipHeight(const CBlockIndex* const tip) const
{
    LOCK(cs_height_cache);
    if (tip) {
        m_cached_block_heights.insert(tip->GetBlockHash(), tip->nHeight);
        m_cached_tip_height = tip->nHeight;
    } else {
        m_cached_tip_height = -1;
    }
}

int CInstantSendManager::GetTipHeight() const
{
    // It returns the cached tip height which is updated through notification mechanism
    // If cached tip is not set by any reason, it's okay to return 0 because
    // chainstate is not fully loaded yet and tip is not set
    LOCK(cs_height_cache);
    if (m_cached_tip_height >= 0) {
        return m_cached_tip_height;
    }
    return 0;
}

bool CInstantSendManager::IsInstantSendEnabled() const
{
    return !fReindex && !fImporting && spork_manager.IsSporkActive(SPORK_2_INSTANTSEND_ENABLED);
}

Uint256HashMap<instantsend::InstantSendLockPtr> CInstantSendManager::RemoveConfirmedInstantSendLocks(const CBlockIndex* pindex)
{
    int nUntilHeight = pindex->nHeight;
    auto removeISLocks = db.RemoveConfirmedInstantSendLocks(nUntilHeight);

    db.RemoveArchivedInstantSendLocks(nUntilHeight - 100);

    // Find all previously unlocked TXs that got locked by this fully confirmed (ChainLock) block and remove them
    // from the nonLockedTxs map. Also collect all children of these TXs and mark them for retrying of IS locking.
    std::vector<uint256> toRemove;
    {
        LOCK(cs_nonLocked);
        for (const auto& p : nonLockedTxs) {
            const auto* pindexMined = p.second.pindexMined;

            if (pindexMined && pindex->GetAncestor(pindexMined->nHeight) == pindexMined) {
                toRemove.emplace_back(p.first);
            }
        }
    }
    for (const auto& txid : toRemove) {
        // This will also add children to pendingRetryTxs
        RemoveNonLockedTx(txid, true);
    }

    return removeISLocks;
}
} // namespace llmq
