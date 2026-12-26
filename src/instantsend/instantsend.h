// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_INSTANTSEND_H
#define BITCOIN_INSTANTSEND_INSTANTSEND_H

#include <instantsend/db.h>
#include <instantsend/lock.h>

#include <net_types.h>
#include <primitives/transaction.h>
#include <saltedhasher.h>
#include <sync.h>
#include <uint256.h>
#include <unordered_lru_cache.h>
#include <util/hasher.h>
#include <util/time.h>

#include <functional>
#include <memory>
#include <optional>
#include <stddef.h>
#include <unordered_map>
#include <utility>
#include <vector>

class CBlock;
class CInv;

class CBlockIndex;
class SporkReader;
namespace util {
struct DbWrapperParams;
} // namespace util
typedef std::shared_ptr<const CTransaction> CTransactionRef;

namespace instantsend {

struct PendingISLockFromPeer {
    NodeId node_id{0};
    InstantSendLockPtr islock;
    //! Verified and announced while it waited for its transaction, so peers may still request it
    bool verified{false};
};

struct PendingISLockEntry : PendingISLockFromPeer {
    uint256 islock_hash;
};

struct PendingState {
    bool m_pending_work{false};
    std::vector<PendingISLockEntry> m_pending_is;
};
} // namespace instantsend

namespace llmq {

class CInstantSendManager
{
private:
    instantsend::CInstantSendDb db;
    const SporkReader& spork_manager;

    // Hard ceiling on the number of peer-supplied InstantSend locks retained in each of
    // the pending queues -- pendingInstantSendLocks (received, not yet BLS-verified) and
    // pendingNoTxInstantSendLocks (verified, awaiting the locked transaction). The work
    // thread drains continuously, so normal operation keeps only a handful pending; this
    // never triggers legitimately, but it bounds memory if a peer floods locks faster than
    // they can be processed.
    static constexpr size_t MAX_PENDING_INSTANTSEND_LOCKS{1024};
    static constexpr size_t MAX_PENDING_INSTANTSEND_LOCKS_BYTES{16 * 1024 * 1024};

    mutable Mutex cs_pendingLocks;
    // Incoming and not verified yet
    Uint256HashMap<instantsend::PendingISLockFromPeer> pendingInstantSendLocks GUARDED_BY(cs_pendingLocks);
    size_t m_pending_islocks_bytes GUARDED_BY(cs_pendingLocks){0};
    // Tried to verify but there is no tx yet
    Uint256HashMap<instantsend::PendingISLockFromPeer> pendingNoTxInstantSendLocks GUARDED_BY(cs_pendingLocks);
    // Verified, judged again once a block is connected
    Uint256HashMap<instantsend::PendingISLockFromPeer> deferredInstantSendLocks GUARDED_BY(cs_pendingLocks);
    // Regtest-only: when false, FetchPendingLocks() hands out nothing so tests can queue a deterministic batch
    bool m_fetch_pending_active GUARDED_BY(cs_pendingLocks){true};

    // TXs which are neither IS locked nor ChainLocked. We use this to determine for which TXs we need to retry IS
    // locking of child TXs
    struct NonLockedTxInfo {
        const CBlockIndex* pindexMined{nullptr};
        CTransactionRef tx;
        Uint256HashSet children;
    };

    mutable Mutex cs_nonLocked;
    Uint256HashMap<NonLockedTxInfo> nonLockedTxs GUARDED_BY(cs_nonLocked);
    std::unordered_map<COutPoint, uint256, SaltedOutpointHasher> nonLockedTxsByOutpoints GUARDED_BY(cs_nonLocked);

    mutable Mutex cs_pendingRetry;
    Uint256HashSet pendingRetryTxs GUARDED_BY(cs_pendingRetry);

    mutable Mutex cs_timingsTxSeen;
    Uint256HashMap<SteadyClock::time_point> timingsTxSeen GUARDED_BY(cs_timingsTxSeen);

    mutable Mutex cs_height_cache;
    static constexpr size_t MAX_BLOCK_HEIGHT_CACHE{16384};
    mutable unordered_lru_cache<uint256, int, StaticSaltedHasher, MAX_BLOCK_HEIGHT_CACHE> m_cached_block_heights
        GUARDED_BY(cs_height_cache);
    mutable int m_cached_tip_height GUARDED_BY(cs_height_cache){-1};

public:
    CInstantSendManager() = delete;
    CInstantSendManager(const CInstantSendManager&) = delete;
    CInstantSendManager& operator=(const CInstantSendManager&) = delete;
    explicit CInstantSendManager(const SporkReader& sporkman, const util::DbWrapperParams& db_params);
    ~CInstantSendManager();

    void AddNonLockedTx(const CTransactionRef& tx, const CBlockIndex* pindexMined)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingLocks, !cs_timingsTxSeen);
    void RemoveNonLockedTx(const uint256& txid, bool retryChildren, bool keepMined = false)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry, !cs_timingsTxSeen);
    /** Queue every tracked unmined asset unlock for another locking attempt. Whether an unlock
     *  may be locked depends on the tip (its height window and the credit pool limit), so this
     *  runs on each connected block. */
    void RetryUnminedAssetUnlocks() EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry);

    instantsend::InstantSendLockPtr AttachISLockToTx(const CTransactionRef& tx) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

    std::unordered_map<const CBlockIndex*, Uint256HashMap<CTransactionRef>> RetrieveISConflicts(
        const uint256& islockHash, const instantsend::InstantSendLock& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingLocks);
    bool HasTxForLock(const uint256& islockHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

    bool IsLocked(const uint256& txHash) const;
    bool IsWaitingForTx(const uint256& txHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /** The verified locks, by hash, that wait for transaction txid */
    [[nodiscard]] std::vector<std::pair<uint256, instantsend::InstantSendLockPtr>> GetWaitingLocks(const uint256& txid) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /** @param[in] claimed_collateral  A coin that tx counts as spending for InstantSend in addition
     *                                 to its lock inputs (CSpecialTxProcessor::GetWithdrawalAddressClaim()) */
    instantsend::InstantSendLockPtr GetConflictingLock(const CTransaction& tx,
                                                       const std::optional<COutPoint>& claimed_collateral = std::nullopt) const;

    /* Helpers for communications between CInstantSendManager & NetInstantSend */
    // This helper returns a bounded batch of pending locks and removes them from the pending queue
    [[nodiscard]] instantsend::PendingState FetchPendingLocks() EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    bool EnqueueInstantSendLock(NodeId from, const uint256& hash, std::shared_ptr<instantsend::InstantSendLock> islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    void SetFetchPendingActive(bool active) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /** The tracked transactions that are neither locked nor mined */
    [[nodiscard]] std::vector<CTransactionRef> GetUnminedNonLockedTxs() const EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked);
    /** Whether a tracked transaction that is not locked is mined */
    [[nodiscard]] bool IsMinedNonLocked(const uint256& txid) const EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked);
    /** The blocks that mined tracked transactions that are not locked: txid, and those that spend
     *  one of inputs */
    [[nodiscard]] std::vector<const CBlockIndex*> GetMinedSpendBlocks(const uint256& txid,
                                                                      const std::vector<COutPoint>& inputs) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked);
    /** Stop retrying to lock a transaction, which stays tracked */
    void RemovePendingRetry(const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingRetry);
    [[nodiscard]] std::vector<CTransactionRef> PrepareTxToRetry()
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry);

    void RemoveBlockISLocks(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex);
    void WriteBlockISLocks(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex);
    void WriteNewISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, std::optional<int> minedHeight)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    //! Returns whether the lock is stored, possibly from before: a new one is dropped while the queue is full.
    [[nodiscard]] bool AddPendingISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! Forget a lock that waits for its transaction.
    void RemovePendingNoTxLock(const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    void DeferISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! Queue the deferred locks to be processed again
    void RetryDeferredISLocks() EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

    //! With upgrades_held, the lock is the held lock of its transaction signed again by a quorum of a newer cycle and
    //! takes its place; both pin the same inputs.
    bool PreVerifyIsLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from,
                         bool upgrades_held = false) const;

    bool AlreadyHave(const CInv& inv) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    bool GetInstantSendLockByHash(const uint256& hash, instantsend::InstantSendLock& ret) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /** A processed lock: stored in the db or awaiting its transaction, not just queued for verification */
    instantsend::InstantSendLockPtr GetProcessedInstantSendLock(const uint256& hash) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    instantsend::InstantSendLockPtr GetInstantSendLockByTxid(const uint256& txid) const;
    /** Calls fn for each lock whose transaction is not in a ChainLocked block yet */
    void ForEachInstantSendLock(const std::function<void(instantsend::InstantSendLock&&)>& fn) const
    {
        db.ForEachInstantSendLock(fn);
    }

    void TransactionIsRemoved(const CTransactionRef& tx)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry, !cs_timingsTxSeen);
    //! Returns the txids of the removed locks, this one's included
    std::vector<uint256> RemoveConflictingLock(const uint256& islockHash, const instantsend::InstantSendLock& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    void TryEmplacePendingLock(const uint256& hash, const NodeId id, const instantsend::InstantSendLockPtr& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

    size_t GetInstantSendLockCount() const;

    struct Counts {
        size_t m_verified{0};
        size_t m_unverified{0};
        size_t m_awaiting_tx{0};
        size_t m_unprotected_tx{0};
    };
    Counts GetCounts() const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks, !cs_nonLocked);

    void CacheBlockHeight(const CBlockIndex* const block_index) const EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    void CacheDisconnectBlock(const CBlockIndex* pindexDisconnected) EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    std::optional<int> GetCachedHeight(const uint256& hash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    void CacheTipHeight(const CBlockIndex* const tip) const EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);
    int GetTipHeight() const EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache);

    bool IsInstantSendEnabled() const;
    Uint256HashMap<instantsend::InstantSendLockPtr> RemoveConfirmedInstantSendLocks(const CBlockIndex* pindex)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry, !cs_timingsTxSeen);
};
} // namespace llmq

#endif // BITCOIN_INSTANTSEND_INSTANTSEND_H
