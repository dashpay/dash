// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/db.h>

#include <chain.h>
#include <compat/endian.h>
#include <dbwrapper.h>
#include <gsl/pointers.h>
#include <hash.h>
#include <instantsend/lock.h>
#include <logging.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <saltedhasher.h>
#include <streams.h>
#include <sync.h>
#include <uint256.h>
#include <unordered_lru_cache.h>
#include <util/fs.h>
#include <util/hasher.h>
#include <util/strencodings.h>

#include <exception>
#include <limits>
#include <stdint.h>
#include <tuple>
#include <utility>
#include <variant>

static constexpr std::string_view DB_ARCHIVED_BY_HASH{"is_a2"};
static constexpr std::string_view DB_ARCHIVED_BY_HEIGHT_AND_HASH{"is_a1"};
static constexpr std::string_view DB_HASH_BY_OUTPOINT{"is_in"};
static constexpr std::string_view DB_HASH_BY_TXID{"is_tx"};
static constexpr std::string_view DB_ISLOCK_BY_HASH{"is_i"};
static constexpr std::string_view DB_MINED_BY_HEIGHT_AND_HASH{"is_m"};
static constexpr std::string_view DB_VERSION{"is_v"};

namespace instantsend {
namespace {
static std::tuple<std::string, uint32_t, uint256> BuildInversedISLockKey(std::string_view k, int nHeight,
                                                                         const uint256& islockHash)
{
    return std::make_tuple(std::string{k}, htobe32_internal(std::numeric_limits<uint32_t>::max() - nHeight), islockHash);
}

/** Reads the iterator's key as an inversed-height key of kind `k`. Keys of other kinds have a
 *  different layout, so the kind is compared before the rest is deserialized: letting the tuple
 *  deserializer fail on them instead costs an exception on every loop exit. */
static bool ReadInversedISLockKey(CDBIterator& it, std::string_view k, std::tuple<std::string, uint32_t, uint256>& key)
{
    try {
        DataStream ss{it.GetKey()};
        ss >> std::get<0>(key);
        if (std::get<0>(key) != k) {
            return false;
        }
        ss >> std::get<1>(key) >> std::get<2>(key);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}
} // anonymous namespace

CInstantSendDb::CInstantSendDb(const util::DbWrapperParams& db_params) :
    db{util::MakeDbWrapper({db_params.path / "llmq" / "isdb", db_params.memory, db_params.wipe, /*cache_size=*/32 << 20, db_params.options})}
{
    Upgrade({db_params.path / "llmq" / "isdb", db_params.memory, /*wipe=*/true, /*cache_size=*/32 << 20});
}

CInstantSendDb::~CInstantSendDb() = default;

void CInstantSendDb::Upgrade(const util::DbWrapperParams& db_params)
{
    LOCK(cs_db);
    int v{0};
    if (!db->Read(DB_VERSION, v) || v < CInstantSendDb::CURRENT_VERSION) {
        // Wipe db
        db.reset();
        db = util::MakeDbWrapper(db_params);
        CDBBatch batch(*db);
        batch.Write(DB_VERSION, CInstantSendDb::CURRENT_VERSION);
        // Sync DB changes to disk
        db->WriteBatch(batch, /*fSync=*/true);
        batch.Clear();
    }
}

void CInstantSendDb::WriteNewInstantSendLock(const uint256& hash, const InstantSendLockPtr& islock, int nHeight)
{
    LOCK(cs_db);
    CDBBatch batch(*db);
    if (const uint256 replaced{GetInstantSendLockHashByTxidInternal(islock->txid)}; !replaced.IsNull() && replaced != hash) {
        batch.Erase(std::make_tuple(DB_ISLOCK_BY_HASH, replaced));
        WriteInstantSendLockArchived(batch, replaced, nHeight);
        islockCache.erase(replaced);
    }
    batch.Write(std::make_tuple(DB_ISLOCK_BY_HASH, hash), *islock);
    batch.Write(std::make_tuple(DB_HASH_BY_TXID, islock->txid), hash);
    for (const auto& in : islock->inputs) {
        batch.Write(std::make_tuple(DB_HASH_BY_OUTPOINT, in), hash);
    }
    db->WriteBatch(batch);

    islockCache.insert(hash, islock);
    txidCache.insert(islock->txid, hash);
    missingTxidCache.erase(islock->txid);
    for (const auto& in : islock->inputs) {
        outpointCache.insert(in, hash);
        missingOutpointCache.erase(in);
    }
}

void CInstantSendDb::RemoveInstantSendLock(CDBBatch& batch, const uint256& hash, const InstantSendLock& islock,
                                           bool keep_cache)
{
    AssertLockHeld(cs_db);

    batch.Erase(std::make_tuple(DB_ISLOCK_BY_HASH, hash));
    batch.Erase(std::make_tuple(DB_HASH_BY_TXID, islock.txid));
    for (auto& in : islock.inputs) {
        batch.Erase(std::make_tuple(DB_HASH_BY_OUTPOINT, in));
    }

    if (!keep_cache) {
        EraseInstantSendLockCache(hash, islock);
    }
}

void CInstantSendDb::EraseInstantSendLockCache(const uint256& hash, const InstantSendLock& islock)
{
    AssertLockHeld(cs_db);

    // Another lock on the same txid or input may have replaced this lock's index entries
    const auto erase_owned = [&](auto& cache, const auto& key) {
        uint256 cached_hash;
        if (cache.get(key, cached_hash) && cached_hash == hash) cache.erase(key);
    };
    islockCache.erase(hash);
    erase_owned(txidCache, islock.txid);
    for (const auto& in : islock.inputs) {
        erase_owned(outpointCache, in);
    }
}

void CInstantSendDb::WriteInstantSendLockMined(const uint256& hash, int nHeight)
{
    LOCK(cs_db);
    CDBBatch batch(*db);
    WriteInstantSendLockMined(batch, hash, nHeight);
    db->WriteBatch(batch);
}

void CInstantSendDb::WriteInstantSendLockMined(CDBBatch& batch, const uint256& hash, int nHeight)
{
    AssertLockHeld(cs_db);
    batch.Write(BuildInversedISLockKey(DB_MINED_BY_HEIGHT_AND_HASH, nHeight, hash), true);
}

void CInstantSendDb::RemoveInstantSendLockMined(CDBBatch& batch, const uint256& hash, int nHeight)
{
    AssertLockHeld(cs_db);
    batch.Erase(BuildInversedISLockKey(DB_MINED_BY_HEIGHT_AND_HASH, nHeight, hash));
}

void CInstantSendDb::WriteInstantSendLockArchived(CDBBatch& batch, const uint256& hash, int nHeight)
{
    AssertLockHeld(cs_db);
    batch.Write(BuildInversedISLockKey(DB_ARCHIVED_BY_HEIGHT_AND_HASH, nHeight, hash), true);
    batch.Write(std::make_tuple(DB_ARCHIVED_BY_HASH, hash), true);
}

Uint256HashMap<InstantSendLockPtr> CInstantSendDb::RemoveConfirmedInstantSendLocks(int nUntilHeight)
{
    LOCK(cs_db);
    if (nUntilHeight <= best_confirmed_height) {
        LogPrint(BCLog::ALL, "CInstantSendDb::%s -- Attempting to confirm height %d, however we've already confirmed height %d. This should never happen.\n", __func__,
                 nUntilHeight, best_confirmed_height);
        return {};
    }
    best_confirmed_height = nUntilHeight;

    auto it = std::unique_ptr<CDBIterator>(db->NewIterator());

    auto firstKey = BuildInversedISLockKey(DB_MINED_BY_HEIGHT_AND_HASH, nUntilHeight, uint256());

    it->Seek(firstKey);

    CDBBatch batch(*db);
    Uint256HashMap<InstantSendLockPtr> ret;
    while (it->Valid()) {
        decltype(firstKey) curKey;
        if (!ReadInversedISLockKey(*it, DB_MINED_BY_HEIGHT_AND_HASH, curKey)) {
            break;
        }
        uint32_t nHeight = std::numeric_limits<uint32_t>::max() - be32toh_internal(std::get<1>(curKey));
        if (nHeight > static_cast<uint32_t>(nUntilHeight)) {
            break;
        }

        auto& islockHash = std::get<2>(curKey);

        if (auto islock = GetInstantSendLockByHashInternal(islockHash, false)) {
            RemoveInstantSendLock(batch, islockHash, *islock);
            ret.try_emplace(islockHash, std::move(islock));
        }

        // archive the islock hash, so that we're still able to check if we've seen the islock in the past
        WriteInstantSendLockArchived(batch, islockHash, nHeight);

        batch.Erase(curKey);

        it->Next();
    }

    if (batch.SizeEstimate() > 0) {
        db->WriteBatch(batch);
    }

    return ret;
}

void CInstantSendDb::RemoveArchivedInstantSendLocks(int nUntilHeight)
{
    LOCK(cs_db);
    if (nUntilHeight <= 0) {
        return;
    }

    auto it = std::unique_ptr<CDBIterator>(db->NewIterator());

    auto firstKey = BuildInversedISLockKey(DB_ARCHIVED_BY_HEIGHT_AND_HASH, nUntilHeight, uint256());

    it->Seek(firstKey);

    CDBBatch batch(*db);
    while (it->Valid()) {
        decltype(firstKey) curKey;
        if (!ReadInversedISLockKey(*it, DB_ARCHIVED_BY_HEIGHT_AND_HASH, curKey)) {
            break;
        }
        uint32_t nHeight = std::numeric_limits<uint32_t>::max() - be32toh_internal(std::get<1>(curKey));
        if (nHeight > static_cast<uint32_t>(nUntilHeight)) {
            break;
        }

        auto& islockHash = std::get<2>(curKey);
        batch.Erase(std::make_tuple(DB_ARCHIVED_BY_HASH, islockHash));
        batch.Erase(curKey);

        it->Next();
    }

    if (batch.SizeEstimate() > 0) {
        db->WriteBatch(batch);
    }
}

void CInstantSendDb::WriteBlockInstantSendLocks(const gsl::not_null<std::shared_ptr<const CBlock>>& pblock,
                                                gsl::not_null<const CBlockIndex*> pindexConnected)
{
    LOCK(cs_db);
    CDBBatch batch(*db);
    for (const auto& tx : pblock->vtx) {
        if (!HasLockInputs(*tx)) {
            continue;
        }
        uint256 islockHash = GetInstantSendLockHashByTxidInternal(tx->GetHash());
        // update DB about when an IS lock was mined
        if (!islockHash.IsNull()) {
            WriteInstantSendLockMined(batch, islockHash, pindexConnected->nHeight);
        }
    }
    if (batch.SizeEstimate() > 0) {
        db->WriteBatch(batch);
    }
}

void CInstantSendDb::RemoveBlockInstantSendLocks(const gsl::not_null<std::shared_ptr<const CBlock>>& pblock,
                                                 gsl::not_null<const CBlockIndex*> pindexDisconnected)
{
    LOCK(cs_db);
    CDBBatch batch(*db);
    for (const auto& tx : pblock->vtx) {
        if (!HasLockInputs(*tx)) {
            continue;
        }
        uint256 islockHash = GetInstantSendLockHashByTxidInternal(tx->GetHash());
        if (!islockHash.IsNull()) {
            RemoveInstantSendLockMined(batch, islockHash, pindexDisconnected->nHeight);
        }
    }
    if (batch.SizeEstimate() > 0) {
        db->WriteBatch(batch);
    }
}

bool CInstantSendDb::KnownInstantSendLock(const uint256& islockHash) const
{
    LOCK(cs_db);
    return GetInstantSendLockByHashInternal(islockHash) != nullptr ||
           db->Exists(std::make_tuple(DB_ARCHIVED_BY_HASH, islockHash));
}

size_t CInstantSendDb::GetInstantSendLockCount() const
{
    LOCK(cs_db);
    auto it = std::unique_ptr<CDBIterator>(db->NewIterator());
    auto firstKey = std::make_tuple(std::string{DB_ISLOCK_BY_HASH}, uint256());

    it->Seek(firstKey);

    size_t cnt = 0;
    while (it->Valid()) {
        decltype(firstKey) curKey;
        if (!it->GetKey(curKey) || std::get<0>(curKey) != DB_ISLOCK_BY_HASH) {
            break;
        }

        cnt++;

        it->Next();
    }

    return cnt;
}

void CInstantSendDb::ForEachInstantSendLock(const std::function<void(InstantSendLock&&)>& fn) const
{
    // The iterator reads a snapshot of the database taken here, so the scan does not need cs_db
    const std::unique_ptr<CDBIterator> it{WITH_LOCK(cs_db, return db->NewIterator())};
    auto firstKey = std::make_tuple(std::string{DB_ISLOCK_BY_HASH}, uint256());
    for (it->Seek(firstKey); it->Valid(); it->Next()) {
        decltype(firstKey) curKey;
        if (!it->GetKey(curKey) || std::get<0>(curKey) != DB_ISLOCK_BY_HASH) break;
        InstantSendLock islock;
        if (it->GetValue(islock)) fn(std::move(islock));
    }
}

InstantSendLockPtr CInstantSendDb::GetInstantSendLockByHashInternal(const uint256& hash, bool use_cache) const
{
    AssertLockHeld(cs_db);
    if (hash.IsNull()) {
        return nullptr;
    }

    InstantSendLockPtr ret;
    if (use_cache && islockCache.get(hash, ret)) {
        return ret;
    }

    ret = std::make_shared<InstantSendLock>();
    bool exists = db->Read(std::make_tuple(DB_ISLOCK_BY_HASH, hash), *ret);
    if (!exists || (::SerializeHash(*ret) != hash)) {
        ret = nullptr;
    }
    islockCache.insert(hash, ret);
    return ret;
}

uint256 CInstantSendDb::GetInstantSendLockHashByTxidInternal(const uint256& txid) const
{
    AssertLockHeld(cs_db);
    uint256 islockHash;
    if (txidCache.get(txid, islockHash)) {
        return islockHash;
    }
    if (missingTxidCache.exists(txid)) {
        return {};
    }
    if (!db->Read(std::make_tuple(DB_HASH_BY_TXID, txid), islockHash)) {
        missingTxidCache.insert(txid, true);
        return {};
    }
    txidCache.insert(txid, islockHash);
    return islockHash;
}

InstantSendLockPtr CInstantSendDb::GetInstantSendLockByTxid(const uint256& txid) const
{
    LOCK(cs_db);
    return GetInstantSendLockByHashInternal(GetInstantSendLockHashByTxidInternal(txid));
}

InstantSendLockPtr CInstantSendDb::GetInstantSendLockByInput(const COutPoint& outpoint) const
{
    LOCK(cs_db);
    uint256 islockHash;
    if (!outpointCache.get(outpoint, islockHash)) {
        if (missingOutpointCache.exists(outpoint)) {
            return nullptr;
        }
        if (!db->Read(std::make_tuple(DB_HASH_BY_OUTPOINT, outpoint), islockHash)) {
            missingOutpointCache.insert(outpoint, true);
            return nullptr;
        }
        outpointCache.insert(outpoint, islockHash);
    }
    return GetInstantSendLockByHashInternal(islockHash);
}

std::vector<uint256> CInstantSendDb::GetInstantSendLocksByParent(const uint256& parent) const
{
    AssertLockHeld(cs_db);
    auto it = std::unique_ptr<CDBIterator>(db->NewIterator());
    auto firstKey = std::make_tuple(std::string{DB_HASH_BY_OUTPOINT}, COutPoint(Txid::FromUint256(parent), 0));
    it->Seek(firstKey);

    std::vector<uint256> result;

    while (it->Valid()) {
        decltype(firstKey) curKey;
        if (!it->GetKey(curKey) || std::get<0>(curKey) != DB_HASH_BY_OUTPOINT) {
            break;
        }
        const auto& outpoint = std::get<1>(curKey);
        if (outpoint.hash != parent) {
            break;
        }

        uint256 islockHash;
        if (!it->GetValue(islockHash)) {
            break;
        }
        result.emplace_back(islockHash);
        it->Next();
    }

    return result;
}

std::vector<std::pair<uint256, uint256>> CInstantSendDb::RemoveChainedInstantSendLocks(const uint256& islockHash,
                                                                                       const InstantSendLock& islock,
                                                                                       int nHeight)
{
    LOCK(cs_db);
    std::vector<std::pair<uint256, uint256>> result;

    std::vector<uint256> stack;
    Uint256HashSet added;
    stack.emplace_back(islock.txid);

    CDBBatch batch(*db);
    while (!stack.empty()) {
        auto children = GetInstantSendLocksByParent(stack.back());
        stack.pop_back();

        for (auto& childIslockHash : children) {
            auto childIsLock = GetInstantSendLockByHashInternal(childIslockHash, false);
            if (!childIsLock) {
                continue;
            }

            RemoveInstantSendLock(batch, childIslockHash, *childIsLock, false);
            WriteInstantSendLockArchived(batch, childIslockHash, nHeight);
            result.emplace_back(childIslockHash, childIsLock->txid);

            if (added.emplace(childIsLock->txid).second) {
                stack.emplace_back(childIsLock->txid);
            }
        }
    }

    if (GetInstantSendLockByHashInternal(islockHash, /*use_cache=*/false)) {
        RemoveInstantSendLock(batch, islockHash, islock);
    }
    // Also needed when the lock was already confirmed: that removed it from the db but kept it cached
    EraseInstantSendLockCache(islockHash, islock);
    WriteInstantSendLockArchived(batch, islockHash, nHeight);
    result.emplace_back(islockHash, islock.txid);

    db->WriteBatch(batch);

    return result;
}
} // namespace instantsend
