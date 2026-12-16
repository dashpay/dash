// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <evo/evodb.h>

#include <dbwrapper.h>
#include <kernel/cs_main.h>
#include <span.h>
#include <streams.h>
#include <sync.h>
#include <uint256.h>
#include <util/fs.h>

#include <algorithm>
#include <assert.h>
#include <cstddef>

CEvoDBScopedCommitter::CEvoDBScopedCommitter(CEvoDB& _evoDB) :
    evoDB{_evoDB}
{
}

CEvoDBScopedCommitter::~CEvoDBScopedCommitter()
{
    if (!didCommitOrRollback)
        Rollback();
}

void CEvoDBScopedCommitter::Commit()
{
    assert(!didCommitOrRollback);
    didCommitOrRollback = true;
    evoDB.CommitCurTransaction();
}

void CEvoDBScopedCommitter::Rollback()
{
    assert(!didCommitOrRollback);
    didCommitOrRollback = true;
    evoDB.RollbackCurTransaction();
}

CEvoDB::CEvoDB(const util::DbWrapperParams& db_params) :
    db{util::MakeDbWrapper({db_params.path / "evodb", db_params.memory, db_params.wipe, /*cache_size=*/64 << 20, db_params.options})},
    rootBatch{*db},
    rootDBTransaction{*db, rootBatch},
    curDBTransaction{rootDBTransaction, rootDBTransaction}
{
}

CEvoDB::~CEvoDB() = default;

std::unique_ptr<CEvoDBScopedCommitter> CEvoDB::BeginTransaction()
{
    AssertLockHeld(::cs_main);
    LOCK(cs);
    assert(!active_transaction_thread.has_value());
    active_transaction_thread = std::this_thread::get_id();
    return std::make_unique<CEvoDBScopedCommitter>(*this);
}

void CEvoDB::CommitCurTransaction()
{
    AssertLockHeld(::cs_main);
    LOCK(cs);
    assert(active_transaction_thread.has_value());
    curDBTransaction.Commit();
    active_transaction_thread.reset();
}

void CEvoDB::RollbackCurTransaction()
{
    AssertLockHeld(::cs_main);
    LOCK(cs);
    assert(active_transaction_thread.has_value());
    curDBTransaction.Clear();
    active_transaction_thread.reset();
}

bool CEvoDB::CommitRootTransaction(bool sync)
{
    AssertLockHeld(::cs_main);
    LOCK(cs);
    assert(curDBTransaction.IsClean());
    rootDBTransaction.Commit();
    bool ret = db->WriteBatch(rootBatch, sync);
    rootBatch.Clear();
    return ret;
}

bool CEvoDB::ReadBestBlock(uint256& hash)
{
    LOCK(cs);
    return curDBTransaction.Read(EVODB_BEST_BLOCK, hash);
}

bool CEvoDB::VerifyBestBlock(const uint256& hash)
{
    // Make sure evodb is consistent.
    // If we already have best block hash saved, the previous block should match it.
    uint256 hash_best_block;
    return ReadBestBlock(hash_best_block) && hash_best_block == hash;
}

void CEvoDB::WriteBestBlock(const uint256& hash)
{
    LOCK(cs);
    curDBTransaction.Write(EVODB_BEST_BLOCK, hash);
}

bool CEvoDB::MergeSnapshot(CEvoDB& snapshot, const uint256& snapshot_tip)
{
    AssertLockHeld(::cs_main);
    LOCK2(cs, snapshot.cs);
    assert(!active_transaction_thread && rootDBTransaction.IsClean());
    assert(!snapshot.active_transaction_thread && snapshot.rootDBTransaction.IsClean());

    static constexpr size_t BATCH_SIZE{16 << 20};
    DataStream best_block_key{};
    best_block_key << EVODB_BEST_BLOCK;
    CDBBatch batch{*db};
    std::unique_ptr<CDBIterator> it{snapshot.db->NewIterator()};
    for (it->SeekToFirst(); it->Valid(); it->Next()) {
        const DataStream key{it->GetKey()};
        if (std::ranges::equal(key, best_block_key)) continue;
        DataStream value{};
        if (!snapshot.db->ReadDataStream(key, value)) return false;
        batch.Write(key, Span<const std::byte>{value});
        if (batch.SizeEstimate() > BATCH_SIZE) {
            if (!db->WriteBatch(batch)) return false;
            batch.Clear();
        }
    }
    if (it->HasError()) return false;
    batch.Write(EVODB_SNAPSHOT_PROMOTION, snapshot_tip);
    return db->WriteBatch(batch, /*fSync=*/true);
}

std::optional<uint256> CEvoDB::ReadPendingPromotion()
{
    LOCK(cs);
    uint256 snapshot_tip;
    if (!db->Read(EVODB_SNAPSHOT_PROMOTION, snapshot_tip)) return std::nullopt;
    return snapshot_tip;
}

bool CEvoDB::FinishPromotion(const uint256& snapshot_tip)
{
    LOCK(cs);
    assert(rootDBTransaction.IsClean());
    CDBBatch batch{*db};
    batch.Write(EVODB_BEST_BLOCK, snapshot_tip);
    batch.Erase(EVODB_SNAPSHOT_PROMOTION);
    return db->WriteBatch(batch, /*fSync=*/true);
}

