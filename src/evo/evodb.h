// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_EVO_EVODB_H
#define BITCOIN_EVO_EVODB_H

#include <dbwrapper.h>
#include <kernel/cs_main.h>
#include <logging.h>
#include <streams.h>
#include <sync.h>

#include <algorithm>
#include <memory>
#include <optional>
#include <stddef.h>
#include <stdexcept>
#include <string>
#include <thread>

class uint256;

// "b_b" was used in the initial version of deterministic MN storage
// "b_b2" was used after compact diffs were introduced
// "b_b3" was used after masternode type introduction in evoDB
// "b_b4" was used after storing protx version for each masternode in evoDB
static const std::string EVODB_BEST_BLOCK = "b_b4";
//! Present while a validated snapshot chainstate's Evo state is being promoted:
//! its records are merged, the best block becomes the stored snapshot tip once
//! the snapshot coins directory has replaced the background one.
static const std::string EVODB_SNAPSHOT_PROMOTION = "b_sp";

/** Thrown when an independently derived block payload disagrees with the copy
 *  already recorded in EvoDB. This is local state corruption, never evidence
 *  about the block being processed, so it must abort the node rather than
 *  invalidate the block. */
class EvoDbInconsistencyError : public std::runtime_error
{
public:
    using std::runtime_error::runtime_error;
};

/** Thrown when block-derived state that EvoDB should hold for a block is missing. Like a mismatch it
 *  is never evidence about the block, but it does not abort the node: an RPC may ask about a block
 *  whose state was never stored. */
class EvoDbMissingStateError : public EvoDbInconsistencyError
{
public:
    using EvoDbInconsistencyError::EvoDbInconsistencyError;
};

class CEvoDB;

class CEvoDBScopedCommitter
{
private:
    CEvoDB& evoDB;
    bool didCommitOrRollback{false};

public:
    explicit CEvoDBScopedCommitter(CEvoDB& _evoDB);
    ~CEvoDBScopedCommitter();

    void Commit() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    void Rollback() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
};

class CEvoDB
{
public:
    mutable Mutex cs;
private:
    std::unique_ptr<CDBWrapper> db;

    using RootTransaction = CDBTransaction<CDBWrapper, CDBBatch>;
    using CurTransaction = CDBTransaction<RootTransaction, RootTransaction>;

    CDBBatch rootBatch;
    RootTransaction rootDBTransaction;
    CurTransaction curDBTransaction;

    //! The thread that holds the open block transaction, if any.
    std::optional<std::thread::id> active_transaction_thread GUARDED_BY(cs);

public:
    CEvoDB() = delete;
    CEvoDB(const CEvoDB&) = delete;
    CEvoDB& operator=(const CEvoDB&) = delete;
    explicit CEvoDB(const util::DbWrapperParams& db_params);
    ~CEvoDB();

    std::unique_ptr<CEvoDBScopedCommitter> BeginTransaction() EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !cs);

    /** Whether this thread holds an open block-scoped transaction. Writes performed outside one are
     *  never committed and trip the clean-transaction assertion at the next root commit, so callers
     *  reachable from transaction-less contexts (mempool acceptance, mining, RPC) must skip
     *  optional persistence when this is false. */
    bool HasActiveTransaction() const EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        LOCK(cs);
        return active_transaction_thread == std::this_thread::get_id();
    }

    CurTransaction& GetCurTransaction() EXCLUSIVE_LOCKS_REQUIRED(cs)
    {
        AssertLockHeld(cs); // lock must be held from outside as long as the DB transaction is used
        return curDBTransaction;
    }

    template <typename K, typename V>
    bool Read(const K& key, V& value) EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        LOCK(cs);
        return curDBTransaction.Read(key, value);
    }

    template <typename K, typename V>
    void Write(const K& key, const V& value) EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        LOCK(cs);
        curDBTransaction.Write(key, value);
    }

    /**
     * Write immutable block-derived data, accepting an identical existing value.
     * V must have canonical serialization: its bytes must be a pure function of
     * its logical content. Audited call-site types are
     * AbstractEHFManager::Signals, the mined-commitment pair, and CCreditPool.
     * Masternode lists and their diffs are not: they carry ids that depend on
     * how the node derived the parent list.
     */
    template <typename K, typename V>
    bool WriteDerived(const K& key, const V& value) EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        LOCK(cs);
        V existing;
        if (curDBTransaction.Read(key, existing)) {
            DataStream existing_stream{};
            DataStream value_stream{};
            existing_stream << existing;
            value_stream << value;
            const bool matches = existing_stream.size() == value_stream.size() &&
                                 std::equal(existing_stream.begin(), existing_stream.end(), value_stream.begin());
            if (!matches) {
                LogPrintf("ERROR: CEvoDB::WriteDerived: block-derived payload mismatch in EvoDB\n");
                return false;
            }
            return true;
        }
        curDBTransaction.Write(key, value);
        return true;
    }

    template <typename K>
    bool Exists(const K& key) EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        LOCK(cs);
        return curDBTransaction.Exists(key);
    }

    template <typename K>
    void Erase(const K& key) EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        LOCK(cs);
        curDBTransaction.Erase(key);
    }

    CDBWrapper& GetRawDB()
    {
        return *db;
    }

    [[nodiscard]] size_t GetMemoryUsage() const EXCLUSIVE_LOCKS_REQUIRED(!cs)
    {
        LOCK(cs);
        return rootDBTransaction.GetMemoryUsage();
    }

    bool CommitRootTransaction(bool sync = false) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !cs);

    bool IsEmpty() { return db->IsEmpty(); }

    bool ReadBestBlock(uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(!cs);
    bool VerifyBestBlock(const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void WriteBestBlock(const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /** Copy every record of a validated snapshot chainstate's EvoDB except its
     *  best block into this one and mark the promotion to `snapshot_tip` as
     *  pending. Repeating it is harmless. Neither database may hold uncommitted
     *  writes. */
    bool MergeSnapshot(CEvoDB& snapshot, const uint256& snapshot_tip) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !cs, !snapshot.cs);
    //! The snapshot tip of a pending promotion, if any.
    std::optional<uint256> ReadPendingPromotion() EXCLUSIVE_LOCKS_REQUIRED(!cs);
    //! Make the pending promotion's snapshot tip the best block.
    bool FinishPromotion(const uint256& snapshot_tip) EXCLUSIVE_LOCKS_REQUIRED(!cs);

private:
    // only CEvoDBScopedCommitter is allowed to invoke these
    friend class CEvoDBScopedCommitter;
    void CommitCurTransaction() EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !cs);
    void RollbackCurTransaction() EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !cs);
};

#endif // BITCOIN_EVO_EVODB_H
