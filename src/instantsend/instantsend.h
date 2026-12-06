// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_INSTANTSEND_H
#define BITCOIN_INSTANTSEND_INSTANTSEND_H

#include <instantsend/db.h>
#include <instantsend/epochs.h>
#include <instantsend/lock.h>

#include <net_types.h>
#include <protocol.h>
#include <saltedhasher.h>
#include <sync.h>
#include <threadsafety.h>
#include <unordered_lru_cache.h>

#include <functional>
#include <map>
#include <optional>
#include <utility>
#include <vector>

class CBlockIndex;
class DataStream;
class CSporkManager;
namespace Consensus {
struct LLMQParams;
} // namespace Consensus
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
    //! Of BLS24-509, from a peer that proved no key of a valid masternode: few of one such peer are verified together
    bool limited{false};
    //! The valid masternode whose key the peer proved, if it proved one. What is counted for the source of a lock
    //! of BLS24-509, and held against it, is counted for the masternode on whatever connection it comes back.
    uint256 masternode{};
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
    CSporkManager& spork_manager;
    instantsend::LockRules m_rules;

    // Hard ceiling on the number of peer-supplied InstantSend locks retained in each of
    // the pending queues -- pendingInstantSendLocks (received, not yet BLS-verified) and
    // pendingNoTxInstantSendLocks (verified, awaiting the locked transaction). The work
    // thread drains continuously, so normal operation keeps only a handful pending; this
    // never triggers legitimately, but it bounds memory if a peer floods locks faster than
    // they can be processed.
    static constexpr size_t MAX_PENDING_INSTANTSEND_LOCKS{1024};
    //! Locks are verified in batches of up to 32, and a batch that fails is verified again by peer and against
    //! the quorums of the cycle before. On BLS24-509 a lock in a batch costs 54 M instructions against 12 M on
    //! BLS12-381, so a batch takes two unverified locks of a peer that proved no masternode key and leaves its
    //! others for the next: what 32 that fail cost on BLS12-381. A valid masternode has eight, one group of the
    //! batch verifier.
    static constexpr size_t MAX_BLS24_LOCKS_OF_OUTSIDER_IN_BATCH{2};
    static constexpr size_t MAX_BLS24_LOCKS_OF_MASTERNODE_IN_BATCH{8};
    //! Unverified locks of BLS24-509 that one source has in the queue: a sixteenth of it, so that no source fills
    //! it. A lock that finds no room is not taken, and is asked for again from another peer.
    static constexpr size_t MAX_PENDING_BLS24_LOCKS_OF_SOURCE{MAX_PENDING_INSTANTSEND_LOCKS / 16};
    //! How long nothing of BLS24-509 is taken from a source whose lock was refused on its own signature
    static constexpr int64_t BLS24_DISCREDIT_SECONDS{60};
    //! The source of a lock: the masternode, or the connection of a peer that proved none
    using Source = std::pair<uint256, NodeId>;
    static Source SourceOf(const instantsend::PendingISLockFromPeer& pending)
    {
        return pending.masternode.IsNull() ? Source{uint256{}, pending.node_id} : Source{pending.masternode, -1};
    }

    mutable Mutex cs_pendingLocks;
    // Incoming and not verified yet
    Uint256HashMap<instantsend::PendingISLockFromPeer> pendingInstantSendLocks GUARDED_BY(cs_pendingLocks);
    // Tried to verify but there is no tx yet
    Uint256HashMap<instantsend::PendingISLockFromPeer> pendingNoTxInstantSendLocks GUARDED_BY(cs_pendingLocks);
    std::map<Source, int64_t> m_discredited_until GUARDED_BY(cs_pendingLocks);
    //! Locks stored without their transactions (HoldWithoutTx), of which nobody was told yet (in
    //! memory only: after a restart such a lock's transaction is taken when it arrives, untold)
    Uint256HashSet m_held_without_tx GUARDED_BY(cs_pendingLocks);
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
    explicit CInstantSendManager(CSporkManager& sporkman, const util::DbWrapperParams& db_params);
    ~CInstantSendManager();

    using DisregardLock = instantsend::LockRules::DisregardLock;
    /** The rules that give locks epochs; after registering any, call EpochRulesChanged() */
    instantsend::LockRules& Rules() { return m_rules; }
    const instantsend::LockRules& Rules() const { return m_rules; }
    void EpochRulesChanged();
    void WriteOwnInputVote(const COutPoint& outpoint, const instantsend::OwnInputVote& vote) { db.WriteOwnInputVote(outpoint, vote); }
    void EraseOwnInputVote(const COutPoint& outpoint, const instantsend::OwnInputVote& vote) { db.EraseOwnInputVote(outpoint, vote); }
    std::vector<instantsend::OwnInputVote> GetOwnInputVotes(const COutPoint& outpoint) const { return db.GetOwnInputVotes(outpoint); }
    void CleanupOwnInputVotes(int64_t before) { db.CleanupOwnInputVotes(before); }
    /** Every stored lock, and every lock that waits for its transaction, that the rules forget, goes, if what they forget changed (LockRules::TakeForgetScan; tipHeight: for its archive entry) */
    std::vector<instantsend::InstantSendLockPtr> RemoveForgottenLocks(int tipHeight) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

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

    /** Whether a lock of the transaction is stored (where locks have epochs, one that is not forgotten) */
    bool IsLocked(const uint256& txHash) const;
    /** Whether a stored lock of the transaction binds the block built on the tip: what counts as locked for the wallet, the RPCs, miners and signers */
    bool CountsAsLocked(const uint256& txHash) const;
    /** Whether a stored lock of the transaction settles it for a ChainLock (LockRules::SettlesForChainLock): asked by the ChainLock signer only */
    bool SettlesForChainLock(const uint256& txHash) const;
    /** Whether a lock of the transaction waits for it, not forgotten and not passed over by `disregard` (where locks have epochs, a stored one too) */
    bool IsWaitingForTx(const uint256& txHash, const DisregardLock& disregard = {}) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /** A stored lock of another transaction on an input of tx, of any epoch, neither forgotten nor passed over by `disregard` */
    instantsend::InstantSendLockPtr GetConflictingLock(const CTransaction& tx, const DisregardLock& disregard = {}) const;
    std::optional<std::pair</*islock_hash=*/uint256, /*txid=*/uint256>> ConflictingISLockIfAny(
        const CTransaction& tx, const DisregardLock& disregard = {}) const;
    void RemoveConflictingISLocksByTx(const CTransaction& tx) EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache, !cs_pendingLocks);

    /* Helpers for communications between CInstantSendManager & NetInstantSend */
    // This helper returns up to 32 pending locks and remove them from queue of pending
    [[nodiscard]] instantsend::PendingState FetchPendingLocks() EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! `limited`, `masternode`: see PendingISLockFromPeer. False if the queue is full, or the source's share of
    //! it: the lock is not known then, and is taken from whoever announces it next.
    bool EnqueueInstantSendLock(NodeId from, const uint256& hash, std::shared_ptr<instantsend::InstantSendLock> islock,
                                bool limited = false, const uint256& masternode = {})
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    //! A lock of BLS24-509 of this source was verified against the quorum of its own cycle and refused: no honest
    //! peer relays such a lock. For BLS24_DISCREDIT_SECONDS nothing of the curve is taken from the source, and what
    //! it has waiting, unverified, is dropped.
    void DiscreditSource(const instantsend::PendingISLockFromPeer& of) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    [[nodiscard]] bool IsDiscredited(NodeId from, const uint256& masternode) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    void SetFetchPendingActive(bool active) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /** The tracked transactions that are neither locked nor mined */
    [[nodiscard]] std::vector<CTransactionRef> GetUnminedNonLockedTxs() const EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked);
    [[nodiscard]] std::vector<CTransactionRef> GetMinedNonLockedTxs() const EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked);
    /** Whether a tracked transaction that is not locked is mined */
    [[nodiscard]] bool IsMinedNonLocked(const uint256& txid) const EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked);
    /** Stop retrying to lock a transaction, which stays tracked */
    void RemovePendingRetry(const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingRetry);
    [[nodiscard]] std::vector<CTransactionRef> PrepareTxToRetry()
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry);

    void RemoveBlockISLocks(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex);
    void WriteBlockISLocks(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    void WriteNewISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, std::optional<int> minedHeight);
    /** Parks a verified lock until its transaction arrives; false if the queue is full */
    [[nodiscard]] bool AddPendingISLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /** Whether a stored lock of another transaction and another epoch, not forgotten, shares an input with the lock */
    bool ConflictsWithStoredLock(const instantsend::InstantSendLock& islock) const;
    /** Removes the lock by itself if the rules forget it (one may be forgotten from a view made after it was checked) */
    [[nodiscard]] bool RemoveIfForgotten(const uint256& hash, const instantsend::InstantSendLock& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks, !cs_height_cache);
    /** Stores a lock whose transaction is not known, beside a lock it conflicts with */
    void HoldWithoutTx(const uint256& hash, const instantsend::InstantSendLockPtr& islock) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /** Whether the lock was stored without its transaction and nobody was told of it yet; it is then no longer */
    bool TakeHeldWithoutTx(const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    /**
     * Stores every lock that waits for its transaction and shares an input with the lock, of another
     * transaction and another epoch, and not forgotten, and in turn every such lock of those: a node
     * holds them all, whichever came first. Returns them, with their hashes.
     */
    std::vector<std::pair<uint256, instantsend::InstantSendLockPtr>> StoreWaitingConflictsOf(const instantsend::InstantSendLock& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks, !cs_height_cache);
    //! Forget a lock that waits for its transaction.
    void RemovePendingNoTxLock(const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);

    bool PreVerifyIsLock(const uint256& hash, const instantsend::InstantSendLockPtr& islock, NodeId from) const;
    /** Whether the stored lock keeps the lock from being stored: one of its epoch, not forgotten, of its transaction or an input of it */
    bool InTheWay(const instantsend::InstantSendLock& stored, const instantsend::InstantSendLock& islock) const;
    /** Whether a stored lock keeps the lock from being stored (InTheWay) */
    bool StoredLockInTheWay(const instantsend::InstantSendLock& islock) const;

    bool AlreadyHave(const CInv& inv) const EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    bool GetInstantSendLockByHash(const uint256& hash, instantsend::InstantSendLock& ret) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_pendingLocks);
    instantsend::InstantSendLockPtr GetInstantSendLockByTxid(const uint256& txid) const;
    /** Every stored lock of the transaction that is not forgotten, of every epoch */
    std::vector<instantsend::InstantSendLockPtr> GetInstantSendLocksByTxid(const uint256& txid) const;

    void TransactionIsRemoved(const CTransactionRef& tx)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_nonLocked, !cs_pendingRetry, !cs_timingsTxSeen);
    void RemoveConflictingLock(const uint256& islockHash, const instantsend::InstantSendLock& islock)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_height_cache, !cs_pendingLocks);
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
