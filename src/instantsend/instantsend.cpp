// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/instantsend.h>

#include <chainparams.h>
#include <consensus/validation.h>
#include <node/blockstorage.h>
#include <spork.h>
#include <stats/client.h>
#include <util/time.h>

#include <algorithm>

#include <algorithm>

#include <algorithm>
#include <set>

using node::fImporting;
using node::fReindex;

namespace llmq {
CInstantSendManager::CInstantSendManager(CSporkManager& sporkman, const util::DbWrapperParams& db_params) :
    db{db_params},
    spork_manager{sporkman}
{
}

CInstantSendManager::~CInstantSendManager() = default;

void CInstantSendManager::EpochRulesChanged()
{
    db.SetEpochs(m_rules.EpochsPossible());
}

std::vector<instantsend::InstantSendLockPtr> CInstantSendManager::RemoveForgottenLocks(int tipHeight)
{
    std::vector<instantsend::InstantSendLockPtr> removed;
    if (!m_rules.EpochsPossible() || !m_rules.TakeForgetScan()) return removed;
    for (const auto& [hash, islock] : db.GetAllInstantSendLocks()) {
        if (!m_rules.Forgotten(*islock)) continue;
        db.RemoveInstantSendLockAlone(hash, *islock, tipHeight);
        WITH_LOCK(cs_pendingLocks, m_held_without_tx.erase(hash));
        removed.push_back(islock);
    }
    LOCK(cs_pendingLocks);
    std::erase_if(pendingNoTxInstantSendLocks, [&](const auto& waiting) {
        if (!m_rules.Forgotten(*waiting.second.islock)) return false;
        removed.push_back(waiting.second.islock);
        return true;
    });
    return removed;
}

bool ShouldReportISLockTiming() { return g_stats_client->active() || LogAcceptDebug(BCLog::INSTANTSEND); }

bool CInstantSendManager::EnqueueInstantSendLock(NodeId from, const uint256& hash,
                                                 std::shared_ptr<instantsend::InstantSendLock> islock, bool limited,
                                                 const uint256& masternode)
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
    if (pendingInstantSendLocks.size() >= MAX_PENDING_INSTANTSEND_LOCKS) {
        // Drop instead of growing the queue without bound. A peer cannot pin
        // unbounded memory with unverified islocks; honest islocks are re-relayed.
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- pending islock queue full (%d), dropping islock=%s peer=%d\n",
                 __func__, pendingInstantSendLocks.size(), hash.ToString(), from);
        return false;
    }
    instantsend::PendingISLockFromPeer pending{.node_id = from,
                                               .islock = std::move(islock),
                                               .limited = limited,
                                               .masternode = masternode};
    if (pending.islock->nVersion == instantsend::InstantSendLock::BLS24_VERSION && from != -1) {
        const Source source{SourceOf(pending)};
        const size_t of_source{static_cast<size_t>(std::ranges::count_if(pendingInstantSendLocks, [&](const auto& entry) {
            return !entry.second.verified && SourceOf(entry.second) == source;
        }))};
        if (of_source >= MAX_PENDING_BLS24_LOCKS_OF_SOURCE) {
            LogPrint(BCLog::INSTANTSEND,
                     "CInstantSendManager::%s -- %d locks of the peer wait already, not taking islock=%s peer=%d\n",
                     __func__, of_source, hash.ToString(), from);
            return false;
        }
    }
    pendingInstantSendLocks.emplace(hash, std::move(pending));
    return true;
}

void CInstantSendManager::DiscreditSource(const instantsend::PendingISLockFromPeer& of)
{
    const Source source{SourceOf(of)};
    LOCK(cs_pendingLocks);
    const int64_t now{GetTime<std::chrono::seconds>().count()};
    std::erase_if(m_discredited_until, [&](const auto& entry) { return entry.second <= now; });
    m_discredited_until[source] = now + BLS24_DISCREDIT_SECONDS;
    std::erase_if(pendingInstantSendLocks, [&](const auto& entry) {
        return !entry.second.verified && entry.second.islock->nVersion == instantsend::InstantSendLock::BLS24_VERSION &&
               SourceOf(entry.second) == source;
    });
}

bool CInstantSendManager::IsDiscredited(NodeId from, const uint256& masternode) const
{
    LOCK(cs_pendingLocks);
    const auto it{m_discredited_until.find(masternode.IsNull() ? Source{uint256{}, from} : Source{masternode, -1})};
    return it != m_discredited_until.end() && GetTime<std::chrono::seconds>().count() < it->second;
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
    // only process a max 32 locks at a time to avoid duplicate verification of recovered signatures which have been
    // verified by CSigningManager in parallel
    const size_t maxCount = 32;
    // The keys of the removed values are temporaily stored here to avoid invalidating an iterator
    std::vector<uint256> removed;
    removed.reserve(std::min(maxCount, pendingInstantSendLocks.size()));

    std::map<Source, size_t> of_source;
    for (auto& [islockHash, pending] : pendingInstantSendLocks) {
        // Check if we've reached max count
        if (ret.m_pending_is.size() >= maxCount) {
            ret.m_pending_work = true;
            break;
        }
        if (pending.islock->nVersion == instantsend::InstantSendLock::BLS24_VERSION && !pending.verified &&
            pending.node_id != -1 &&
            ++of_source[SourceOf(pending)] >
                (pending.limited ? MAX_BLS24_LOCKS_OF_OUTSIDER_IN_BATCH : MAX_BLS24_LOCKS_OF_MASTERNODE_IN_BATCH)) {
            // With the next batch, when it is known whether this source's locks verify
            ret.m_pending_work = true;
            continue;
        }
        ret.m_pending_is.push_back(instantsend::PendingISLockEntry{std::move(pending), islockHash});
        removed.emplace_back(islockHash);
    }

    for (const auto& islockHash : removed) {
        pendingInstantSendLocks.erase(islockHash);
    }

    return ret;
}

bool CInstantSendManager::PreVerifyIsLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from) const
{
    if (db.KnownInstantSendLock(hash)) {
        return false;
    }

    if (std::ranges::any_of(db.GetInstantSendLocksByTxid(islock->txid), [&](const auto& stored) { return InTheWay(*stored, *islock); })) {
        // can happen, nothing to do
        return false;
    }
    for (const auto& in : islock->inputs) {
        for (const auto& sameOutpointIsLock : db.GetInstantSendLocksByInput(in)) {
            if (!InTheWay(*sameOutpointIsLock, *islock)) continue;
            // The lock we hold stays until a ChainLock decides between the two
            LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: conflicting outpoint in islock. input=%s, other islock=%s, peer=%d\n", __func__,
                      islock->txid.ToString(), hash.ToString(), in.ToStringShort(), ::SerializeHash(*sameOutpointIsLock).ToString(), from);
            return false;
        }
    }
    return true;
}

bool CInstantSendManager::InTheWay(const instantsend::InstantSendLock& stored, const instantsend::InstantSendLock& islock) const
{
    // Locks of different epochs are stored side by side, whatever came first: only one of the
    // same epoch is in the way. A forgotten lock is in nobody's way.
    return stored.epoch == islock.epoch && !m_rules.Forgotten(stored);
}

bool CInstantSendManager::StoredLockInTheWay(const instantsend::InstantSendLock& islock) const
{
    const auto in_the_way = [&](const auto& stored) { return InTheWay(*stored, islock); };
    return std::ranges::any_of(db.GetInstantSendLocksByTxid(islock.txid), in_the_way) ||
           std::ranges::any_of(islock.inputs, [&](const COutPoint& in) { return std::ranges::any_of(db.GetInstantSendLocksByInput(in), in_the_way); });
}

void CInstantSendManager::WriteNewISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock,
                                         std::optional<int> minedHeight)
{
    db.WriteNewInstantSendLock(hash, islock);
    if (minedHeight.has_value()) {
        db.WriteInstantSendLockMined(hash, *minedHeight);
    }
}

bool CInstantSendManager::AddPendingISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from)
{
    // put it in a separate pending map and try again later
    LOCK(cs_pendingLocks);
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

bool CInstantSendManager::ConflictsWithStoredLock(const instantsend::InstantSendLock& islock) const
{
    return std::ranges::any_of(islock.inputs, [&](const COutPoint& in) {
        return std::ranges::any_of(db.GetInstantSendLocksByInput(in), [&](const auto& stored) {
            return stored->txid != islock.txid && stored->epoch != islock.epoch && !m_rules.Forgotten(*stored);
        });
    });
}

void CInstantSendManager::HoldWithoutTx(const uint256& hash, const instantsend::InstantSendLockPtr& islock)
{
    // (marked before it is stored: its transaction may arrive as soon as it is)
    WITH_LOCK(cs_pendingLocks, m_held_without_tx.insert(hash));
    WriteNewISLock(hash, islock, std::nullopt);
}

bool CInstantSendManager::RemoveIfForgotten(const uint256& hash, const instantsend::InstantSendLock& islock)
{
    if (!m_rules.Forgotten(islock)) return false;
    db.RemoveInstantSendLockAlone(hash, islock, GetTipHeight());
    WITH_LOCK(cs_pendingLocks, m_held_without_tx.erase(hash));
    return true;
}

bool CInstantSendManager::TakeHeldWithoutTx(const uint256& hash)
{
    LOCK(cs_pendingLocks);
    return m_held_without_tx.erase(hash) != 0;
}

std::vector<std::pair<uint256, instantsend::InstantSendLockPtr>> CInstantSendManager::StoreWaitingConflictsOf(
    const instantsend::InstantSendLock& islock)
{
    std::vector<std::pair<uint256, instantsend::InstantSendLockPtr>> stored;
    // (each lock stored here may in turn conflict with another that waits)
    std::vector<const instantsend::InstantSendLock*> to_check{&islock};
    while (!to_check.empty()) {
        const instantsend::InstantSendLock& held{*to_check.back()};
        to_check.pop_back();
        const std::set<COutPoint> inputs(held.inputs.begin(), held.inputs.end());
        std::vector<std::pair<uint256, instantsend::InstantSendLockPtr>> candidates;
        {
            LOCK(cs_pendingLocks);
            for (const auto& [hash, waiting] : pendingNoTxInstantSendLocks) {
                const auto& other{waiting.islock};
                if (other->txid != held.txid && other->epoch != held.epoch && !m_rules.Forgotten(*other) &&
                    std::ranges::any_of(other->inputs, [&](const COutPoint& in) { return inputs.contains(in); })) {
                    candidates.emplace_back(hash, other);
                }
            }
        }
        // Each is held only where a lock of its own epoch is not in the way, as it would not be
        // taken if it came now: one at a time, so that two of one epoch are not both held
        for (const auto& [hash, other] : candidates) {
            if (StoredLockInTheWay(*other)) continue;
            if (WITH_LOCK(cs_pendingLocks, return pendingNoTxInstantSendLocks.erase(hash)) == 0) continue;
            HoldWithoutTx(hash, other);
            if (RemoveIfForgotten(hash, *other)) continue;
            stored.emplace_back(hash, other);
            to_check.push_back(other.get());
        }
    }
    return stored;
}

void CInstantSendManager::RemovePendingNoTxLock(const uint256& hash)
{
    LOCK(cs_pendingLocks);
    pendingNoTxInstantSendLocks.erase(hash);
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
    // (a lock held without its transaction whose transaction is mined is told of no more)
    if (WITH_LOCK(cs_pendingLocks, return m_held_without_tx.empty())) return;
    std::vector<uint256> mined;
    for (const auto& tx : pblock->vtx) {
        for (const auto& islock : db.GetInstantSendLocksByTxid(tx->GetHash())) mined.push_back(::SerializeHash(*islock));
    }
    LOCK(cs_pendingLocks);
    for (const auto& hash : mined) m_held_without_tx.erase(hash);
}

void CInstantSendManager::RemoveBlockISLocks(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex)
{
    db.RemoveBlockInstantSendLocks(pblock, pindex);
}

instantsend::InstantSendLockPtr CInstantSendManager::AttachISLockToTx(const CTransactionRef& tx)
{
    LOCK(cs_pendingLocks);
    // (one per epoch at most)
    instantsend::InstantSendLockPtr first;
    for (auto it = pendingNoTxInstantSendLocks.begin(); it != pendingNoTxInstantSendLocks.end();) {
        if (it->second.islock->txid != tx->GetHash()) {
            ++it;
            continue;
        }

        // we received an islock earlier, let's put it back into pending and verify/lock
        LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, islock=%s\n", __func__,
                 tx->GetHash().ToString(), it->first.ToString());
        if (!first || (!m_rules.BindsNext(*first) && m_rules.BindsNext(*it->second.islock))) first = it->second.islock;
        // A copy that a peer sent meanwhile may already be queued.
        pendingInstantSendLocks.try_emplace(it->first, it->second).first->second.verified = true;
        it = pendingNoTxInstantSendLocks.erase(it);
        if (!m_rules.EpochsPossible()) break;
    }
    return first;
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
        } else if (nonLockedTxInfo.tx == nullptr || nonLockedTxInfo.tx->GetInstanceHash() != tx->GetInstanceHash()) {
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

std::vector<CTransactionRef> CInstantSendManager::GetMinedNonLockedTxs() const
{
    std::vector<CTransactionRef> txns;
    LOCK(cs_nonLocked);
    for (const auto& [_, info] : nonLockedTxs) {
        if (info.tx && info.pindexMined) txns.push_back(info.tx);
    }
    return txns;
}

bool CInstantSendManager::IsMinedNonLocked(const uint256& txid) const
{
    LOCK(cs_nonLocked);
    const auto it{nonLockedTxs.find(txid)};
    return it != nonLockedTxs.end() && it->second.pindexMined != nullptr;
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
    if (!pendingInstantSendLocks.count(hash)) {
        pendingInstantSendLocks.emplace(hash, instantsend::PendingISLockFromPeer{id, islock});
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

void CInstantSendManager::RemoveConflictingLock(const uint256& islockHash, const instantsend::InstantSendLock& islock)
{
    LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: Removing ISLOCK and its chained children\n", __func__,
              islock.txid.ToString(), islockHash.ToString());
    const int tipHeight = GetTipHeight();

    auto removedIslocks = db.RemoveChainedInstantSendLocks(islockHash, islock, tipHeight);
    if (m_rules.EpochsPossible()) {
        LOCK(cs_pendingLocks);
        m_held_without_tx.erase(islockHash);
        for (const auto& h : removedIslocks) m_held_without_tx.erase(h);
    }
    for (const auto& h : removedIslocks) {
        LogPrintf("CInstantSendManager::%s -- txid=%s, islock=%s: removed (child) ISLOCK %s\n", __func__,
                  islock.txid.ToString(), islockHash.ToString(), h.ToString());
    }
}

bool CInstantSendManager::AlreadyHave(const CInv& inv) const
{
    if (!IsInstantSendEnabled()) {
        return true;
    }

    return WITH_LOCK(cs_pendingLocks, return pendingInstantSendLocks.count(inv.hash) != 0 ||
                                             pendingNoTxInstantSendLocks.count(inv.hash) != 0) ||
           db.KnownInstantSendLock(inv.hash);
}

bool CInstantSendManager::GetInstantSendLockByHash(const uint256& hash, instantsend::InstantSendLock& ret) const
{
    if (!IsInstantSendEnabled()) {
        return false;
    }

    auto islock = db.GetInstantSendLockByHash(hash);
    // (a forgotten lock is not served while it waits to be deleted)
    if (islock && m_rules.Forgotten(*islock)) return false;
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
        if (m_rules.Forgotten(*islock)) return false;
    }
    ret = *islock;
    return true;
}

instantsend::InstantSendLockPtr CInstantSendManager::GetInstantSendLockByTxid(const uint256& txid) const
{
    if (!IsInstantSendEnabled()) {
        return nullptr;
    }

    if (!m_rules.EpochsPossible()) return db.GetInstantSendLockByTxid(txid);
    // The one that binds the next block, else any that is not forgotten
    instantsend::InstantSendLockPtr found;
    for (auto& islock : db.GetInstantSendLocksByTxid(txid)) {
        if (m_rules.Forgotten(*islock)) continue;
        if (m_rules.BindsNext(*islock)) return islock;
        if (!found) found = std::move(islock);
    }
    return found;
}

std::vector<instantsend::InstantSendLockPtr> CInstantSendManager::GetInstantSendLocksByTxid(const uint256& txid) const
{
    if (!IsInstantSendEnabled()) return {};
    auto locks{db.GetInstantSendLocksByTxid(txid)};
    std::erase_if(locks, [&](const auto& islock) { return m_rules.Forgotten(*islock); });
    return locks;
}

bool CInstantSendManager::IsLocked(const uint256& txHash) const
{
    if (!IsInstantSendEnabled()) {
        return false;
    }

    if (!m_rules.EpochsPossible()) return db.KnownInstantSendLock(db.GetInstantSendLockHashByTxid(txHash));
    return GetInstantSendLockByTxid(txHash) != nullptr;
}

bool CInstantSendManager::CountsAsLocked(const uint256& txHash) const
{
    if (!m_rules.EpochsPossible()) return IsLocked(txHash);
    const auto islock{GetInstantSendLockByTxid(txHash)};
    return islock && m_rules.BindsNext(*islock);
}

bool CInstantSendManager::SettlesForChainLock(const uint256& txHash) const
{
    if (!m_rules.EpochsPossible()) return IsLocked(txHash);
    return std::ranges::any_of(GetInstantSendLocksByTxid(txHash), [&](const auto& islock) { return m_rules.SettlesForChainLock(*islock); });
}

bool CInstantSendManager::IsWaitingForTx(const uint256& txHash, const DisregardLock& disregard) const
{
    if (!IsInstantSendEnabled()) {
        return false;
    }

    LOCK(cs_pendingLocks);
    auto it = pendingNoTxInstantSendLocks.begin();
    while (it != pendingNoTxInstantSendLocks.end()) {
        if (it->second.islock->txid == txHash && !m_rules.Forgotten(*it->second.islock) &&
            !(disregard && disregard(*it->second.islock))) {
            LogPrint(BCLog::INSTANTSEND, "CInstantSendManager::%s -- txid=%s, islock=%s\n", __func__, txHash.ToString(),
                     it->first.ToString());
            return true;
        }
        ++it;
    }
    if (!m_rules.EpochsPossible()) return false;
    // (one stored without its transaction, beside a lock it conflicts with, waits for it as well)
    return std::ranges::any_of(GetInstantSendLocksByTxid(txHash), [&](const auto& stored) { return !(disregard && disregard(*stored)); });
}

instantsend::InstantSendLockPtr CInstantSendManager::GetConflictingLock(const CTransaction& tx, const DisregardLock& disregard) const
{
    if (!IsInstantSendEnabled()) {
        return nullptr;
    }

    for (const auto& outpoint : instantsend::GetLockInputs(tx)) {
        if (!m_rules.EpochsPossible()) {
            auto otherIsLock = db.GetInstantSendLockByInput(outpoint);
            if (!otherIsLock) {
                continue;
            }

            if (otherIsLock->txid != tx.GetHash() && !(disregard && disregard(*otherIsLock))) {
                return otherIsLock;
            }
            continue;
        }
        // Every lock of another transaction on the input that binds is a conflict, of whichever epoch
        for (auto& otherIsLock : db.GetInstantSendLocksByInput(outpoint)) {
            if (otherIsLock->txid == tx.GetHash() || m_rules.Forgotten(*otherIsLock) || (disregard && disregard(*otherIsLock))) {
                continue;
            }
            return otherIsLock;
        }
    }
    return nullptr;
}

std::optional<std::pair</*islock_hash=*/uint256, /*txid=*/uint256>> CInstantSendManager::ConflictingISLockIfAny(
    const CTransaction& tx, const DisregardLock& disregard) const
{
    const auto islock = GetConflictingLock(tx, disregard);
    if (!islock) return std::nullopt;
    return std::make_pair(::SerializeHash(*islock), islock->txid);
}

void CInstantSendManager::RemoveConflictingISLocksByTx(const CTransaction& tx)
{
    for (const auto& outpoint : instantsend::GetLockInputs(tx)) {
        for (const auto& islock : db.GetInstantSendLocksByInput(outpoint)) {
            if (islock->txid != tx.GetHash()) {
                RemoveConflictingLock(::SerializeHash(*islock), *islock);
            }
        }
    }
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
