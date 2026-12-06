// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_DB_H
#define BITCOIN_INSTANTSEND_DB_H

#include <saltedhasher.h>
#include <sync.h>
#include <uint256.h>
#include <util/hasher.h>

#include <instantsend/lock.h>
#include <unordered_lru_cache.h>

#include <gsl/pointers.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <unordered_map>
#include <vector>

class CBlock;
class CBlockIndex;
class CDBBatch;
class CDBWrapper;
class COutPoint;
namespace util {
struct DbWrapperParams;
} // namespace util

namespace instantsend {
/** This masternode's vote on an input of a lock, of whichever epoch (CInstantSendDb::WriteOwnInputVote) */
struct OwnInputVote {
    uint32_t epoch{EPOCH_DEVELOP};
    uint256 txid;
    int64_t time{0};
    SERIALIZE_METHODS(OwnInputVote, obj) { READWRITE(obj.epoch, obj.txid, obj.time); }
};

class CInstantSendDb
{
private:
    mutable Mutex cs_db;

    static constexpr int CURRENT_VERSION{1};

    int best_confirmed_height GUARDED_BY(cs_db){0};
    //! Whether locks of epochs other than 0 can exist: only then are their indexes read
    bool m_epochs GUARDED_BY(cs_db){false};
    //! Whether a lock of another epoch was ever stored (until one is, its indexes are not read)
    bool m_has_epoch_locks GUARDED_BY(cs_db){false};

    std::unique_ptr<CDBWrapper> db GUARDED_BY(cs_db){nullptr};
    mutable Uint256LruHashMap<InstantSendLockPtr, 10000> islockCache GUARDED_BY(cs_db);
    mutable Uint256LruHashMap<uint256, 10000> txidCache GUARDED_BY(cs_db);

    mutable unordered_lru_cache<COutPoint, uint256, SaltedOutpointHasher, 10000> outpointCache GUARDED_BY(cs_db);
    void WriteInstantSendLockMined(CDBBatch& batch, const uint256& hash, int nHeight) EXCLUSIVE_LOCKS_REQUIRED(cs_db);

    void RemoveInstantSendLockMined(CDBBatch& batch, const uint256& hash, int nHeight) EXCLUSIVE_LOCKS_REQUIRED(cs_db);

    /**
     * This method removes a InstantSend Lock from the database and is called when a tx with an IS lock is confirmed and Chainlocked
     * @param batch Object used to batch many calls together
     * @param hash The hash of the InstantSend Lock
     * @param islock The InstantSend Lock object itself
     * @param keep_cache Should we still keep corresponding entries in the cache or not
     */
    void RemoveInstantSendLock(CDBBatch& batch, const uint256& hash, const InstantSendLock& islock,
                               bool keep_cache = true) EXCLUSIVE_LOCKS_REQUIRED(cs_db);
    void EraseInstantSendLockCache(const uint256& hash, const InstantSendLock& islock) EXCLUSIVE_LOCKS_REQUIRED(cs_db);
    /**
     * Marks an InstantSend Lock as archived.
     * @param batch Object used to batch many calls together
     * @param hash The hash of the InstantSend Lock
     * @param nHeight The height that the transaction was included at
     */
    void WriteInstantSendLockArchived(CDBBatch& batch, const uint256& hash, int nHeight) EXCLUSIVE_LOCKS_REQUIRED(cs_db);
    /**
     * Gets a vector of IS Lock hashes of the IS Locks which rely on or are children of the parent IS Lock
     * @param parent The hash of the parent IS Lock
     * @return Returns a vector of IS Lock hashes
     */
    std::vector<uint256> GetInstantSendLocksByParent(const uint256& parent) const EXCLUSIVE_LOCKS_REQUIRED(cs_db);

    /**
     * See GetInstantSendLockByHash
     */
    InstantSendLockPtr GetInstantSendLockByHashInternal(const uint256& hash, bool use_cache = true) const EXCLUSIVE_LOCKS_REQUIRED(cs_db);

    /**
     * See GetInstantSendLockHashByTxid
     */
    uint256 GetInstantSendLockHashByTxidInternal(const uint256& txid) const EXCLUSIVE_LOCKS_REQUIRED(cs_db);
    //! The hashes of the locks of epochs other than 0 under an index key prefix, for a txid or an outpoint
    template <typename Key>
    std::vector<uint256> GetEpochLockHashes(std::string_view prefix, const Key& key) const EXCLUSIVE_LOCKS_REQUIRED(cs_db);
    //! Every lock hash of the txid, of every epoch
    std::vector<uint256> GetInstantSendLockHashesByTxidInternal(const uint256& txid) const EXCLUSIVE_LOCKS_REQUIRED(cs_db);


    void Upgrade(const util::DbWrapperParams& db_params) EXCLUSIVE_LOCKS_REQUIRED(!cs_db);

public:
    explicit CInstantSendDb(const util::DbWrapperParams& db_params);
    ~CInstantSendDb();

    /** Whether locks of epochs other than 0 can exist on this chain (see instantsend/epochs.h) */
    void SetEpochs(bool epochs) EXCLUSIVE_LOCKS_REQUIRED(!cs_db);

    /**
     * This masternode's votes on an input, one per epoch it voted in, found by the input alone:
     * whether it voted on the input for another transaction in an epoch whose votes count takes as
     * many reads as epochs it voted in, however many count. Kept as long as the votes are
     * (CleanupOwnInputVotes).
     */
    void WriteOwnInputVote(const COutPoint& outpoint, const OwnInputVote& vote) EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    void EraseOwnInputVote(const COutPoint& outpoint, uint32_t epoch) EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    std::vector<OwnInputVote> GetOwnInputVotes(const COutPoint& outpoint) const EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    /** Removes the votes cast before `before` (seconds) */
    void CleanupOwnInputVotes(int64_t before) EXCLUSIVE_LOCKS_REQUIRED(!cs_db);

    /**
     * This method is called when an InstantSend Lock is processed and adds the lock to the database
     * @param hash The hash of the InstantSend Lock
     * @param islock The InstantSend Lock object itself
     */
    void WriteNewInstantSendLock(const uint256& hash, const InstantSendLockPtr& islock) EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    /**
     * This method updates a DB entry for an InstantSend Lock from being not included in a block to being included in a block
     * @param hash The hash of the InstantSend Lock
     * @param nHeight The height that the transaction was included at
     */
    void WriteInstantSendLockMined(const uint256& hash, int nHeight) EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    /**
     * Archives and deletes all IS Locks which were mined into a block before nUntilHeight
     * @param nUntilHeight Removes all IS Locks confirmed up until nUntilHeight
     * @return returns an unordered_map of the hash of the IS Locks and a pointer object to the IS Locks for all IS Locks which were removed
     */
    Uint256HashMap<InstantSendLockPtr> RemoveConfirmedInstantSendLocks(int nUntilHeight) EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    /**
     * Removes IS Locks from the archive if the tx was confirmed 100 blocks before nUntilHeight
     * @param nUntilHeight the height from which to base the remove of archive IS Locks
     */
    void RemoveArchivedInstantSendLocks(int nUntilHeight) EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    void WriteBlockInstantSendLocks(const gsl::not_null<std::shared_ptr<const CBlock>>& pblock, gsl::not_null<const CBlockIndex*> pindexConnected) EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    void RemoveBlockInstantSendLocks(const gsl::not_null<std::shared_ptr<const CBlock>>& pblock, gsl::not_null<const CBlockIndex*> pindexDisconnected) EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    /** The locks whose transaction is in no block: there is no record of a height for them. */
    std::vector<InstantSendLockPtr> UnminedLocks() const EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    bool KnownInstantSendLock(const uint256& islockHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    /**
     * Gets the number of IS Locks which have not been confirmed by a block
     * @return size_t value of the number of IS Locks not confirmed by a block
     */
    size_t GetInstantSendLockCount() const EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    /**
     * Gets a pointer to the IS Lock based on the hash
     * @param hash The hash of the IS Lock
     * @param use_cache Should we try using the cache first or not
     * @return A Pointer object to the IS Lock, returns nullptr if it doesn't exist
     */
    InstantSendLockPtr GetInstantSendLockByHash(const uint256& hash, bool use_cache = true) const EXCLUSIVE_LOCKS_REQUIRED(!cs_db)
    {
        LOCK(cs_db);
        return GetInstantSendLockByHashInternal(hash, use_cache);
    };
    /**
     * Gets an IS Lock hash based on the txid the IS Lock is for
     * @param txid The txid which is being searched for
     * @return Returns the hash the IS Lock of the specified txid, returns uint256() if it doesn't exist
     */
    uint256 GetInstantSendLockHashByTxid(const uint256& txid) const EXCLUSIVE_LOCKS_REQUIRED(!cs_db)
    {
        LOCK(cs_db);
        return GetInstantSendLockHashByTxidInternal(txid);
    };
    /**
     * Gets an IS Lock pointer from the txid given
     * @param txid The txid for which the IS Lock Pointer is being returned
     * @return Returns the IS Lock Pointer associated with the txid, returns nullptr if it doesn't exist
     */
    InstantSendLockPtr GetInstantSendLockByTxid(const uint256& txid) const EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    /**
     * Gets an IS Lock pointer from an input given
     * @param outpoint Since all inputs are really just outpoints that are being spent
     * @return IS Lock Pointer associated with that input.
     */
    InstantSendLockPtr GetInstantSendLockByInput(const COutPoint& outpoint) const EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    /** The locks of the txid, of every epoch (the one of epoch 0 first) */
    std::vector<InstantSendLockPtr> GetInstantSendLocksByTxid(const uint256& txid) const EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    /** The locks that name the input, of every epoch (the one of epoch 0 first) */
    std::vector<InstantSendLockPtr> GetInstantSendLocksByInput(const COutPoint& outpoint) const EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    /** Every stored lock, with its hash */
    std::vector<std::pair<uint256, InstantSendLockPtr>> GetAllInstantSendLocks() const EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    /** Removes the lock alone, none that builds on it, and remembers its hash as an archived one (nHeight: the tip's) */
    void RemoveInstantSendLockAlone(const uint256& hash, const InstantSendLock& islock, int nHeight) EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
    /**
     * Called when a ChainLock invalidated a IS Lock, removes any chained/children IS Locks and the invalidated IS Lock
     * @param islockHash IS Lock hash which has been invalidated
     * @param islock The invalidated IS Lock itself
     * @param nHeight height of the block which received a chainlock and invalidated the IS Lock
     * @return A vector of IS Lock hashes of all IS Locks removed
     */
    std::vector<uint256> RemoveChainedInstantSendLocks(const uint256& islockHash, const InstantSendLock& islock,
                                                       int nHeight) EXCLUSIVE_LOCKS_REQUIRED(!cs_db);
};
} // namespace instantsend

#endif // BITCOIN_INSTANTSEND_DB_H
