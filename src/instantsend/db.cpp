// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/db.h>

#include <chain.h>
#include <common/system.h>
#include <dbwrapper.h>
#include <primitives/block.h>

static constexpr std::string_view DB_ARCHIVED_BY_HASH{"is_a2"};
static constexpr std::string_view DB_ARCHIVED_BY_HEIGHT_AND_HASH{"is_a1"};
static constexpr std::string_view DB_HASH_BY_OUTPOINT{"is_in"};
static constexpr std::string_view DB_HASH_BY_TXID{"is_tx"};
//! The indexes of the locks of epochs other than 0: (prefix, outpoint or txid, epoch) -> lock hash
static constexpr std::string_view DB_HASH_BY_OUTPOINT_EPOCH{"is_ie"};
static constexpr std::string_view DB_HASH_BY_TXID_EPOCH{"is_te"};
//! This masternode's own votes on inputs, by input, and by the time they were cast
static constexpr std::string_view DB_OWN_INPUT_VOTE{"is_ov"};
static constexpr std::string_view DB_OWN_INPUT_VOTE_BY_TIME{"is_ot"};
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

void CInstantSendDb::SetEpochs(bool epochs)
{
    LOCK(cs_db);
    m_epochs = epochs;
    if (!m_epochs) return;
    // Until a lock of another epoch is stored, its indexes are not read at all
    auto it = std::unique_ptr<CDBIterator>(db->NewIterator());
    it->Seek(std::make_tuple(std::string{DB_HASH_BY_TXID_EPOCH}, uint256(), uint32_t{0}));
    std::pair<std::string, uint256> key;
    m_has_epoch_locks = it->Valid() && it->GetKey(key) && key.first == DB_HASH_BY_TXID_EPOCH;
}

void CInstantSendDb::WriteOwnInputVote(const COutPoint& outpoint, const OwnInputVote& vote)
{
    LOCK(cs_db);
    CDBBatch batch(*db);
    batch.Write(std::make_tuple(DB_OWN_INPUT_VOTE, outpoint, vote.epoch), vote);
    batch.Write(std::make_tuple(DB_OWN_INPUT_VOTE_BY_TIME, htobe32_internal(static_cast<uint32_t>(vote.time)), outpoint, vote.epoch), uint8_t{1});
    db->WriteBatch(batch);
}

void CInstantSendDb::EraseOwnInputVote(const COutPoint& outpoint, uint32_t epoch)
{
    LOCK(cs_db);
    // (its time key goes with the cleanup, which finds no vote to remove)
    db->Erase(std::make_tuple(DB_OWN_INPUT_VOTE, outpoint, epoch));
}

std::vector<OwnInputVote> CInstantSendDb::GetOwnInputVotes(const COutPoint& outpoint) const
{
    LOCK(cs_db);
    std::vector<OwnInputVote> votes;
    auto it = std::unique_ptr<CDBIterator>(db->NewIterator());
    for (it->Seek(std::make_tuple(std::string{DB_OWN_INPUT_VOTE}, outpoint, uint32_t{0})); it->Valid(); it->Next()) {
        std::pair<std::string, COutPoint> head;
        if (!it->GetKey(head) || head.first != DB_OWN_INPUT_VOTE || head.second != outpoint) break;
        if (OwnInputVote vote; it->GetValue(vote)) votes.push_back(vote);
    }
    return votes;
}

void CInstantSendDb::CleanupOwnInputVotes(int64_t before)
{
    LOCK(cs_db);
    auto it = std::unique_ptr<CDBIterator>(db->NewIterator());
    CDBBatch batch(*db);
    size_t erased{0};
    for (it->Seek(std::make_tuple(std::string{DB_OWN_INPUT_VOTE_BY_TIME}, uint32_t{0}, COutPoint{}, uint32_t{0})); it->Valid(); it->Next()) {
        std::pair<std::string, uint32_t> head;
        if (!it->GetKey(head) || head.first != DB_OWN_INPUT_VOTE_BY_TIME || be32toh_internal(head.second) >= before) break;
        std::tuple<std::string, uint32_t, COutPoint, uint32_t> key;
        if (!it->GetKey(key)) break;
        batch.Erase(key);
        ++erased;
        // (a later vote on the input in that epoch keeps its entry)
        const auto entry{std::make_tuple(DB_OWN_INPUT_VOTE, std::get<2>(key), std::get<3>(key))};
        if (OwnInputVote vote; db->Read(entry, vote) && static_cast<uint32_t>(vote.time) == be32toh_internal(head.second)) batch.Erase(entry);
    }
    if (erased > 0) db->WriteBatch(batch);
}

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

void CInstantSendDb::WriteNewInstantSendLock(const uint256& hash, const InstantSendLockPtr& islock)
{
    LOCK(cs_db);
    CDBBatch batch(*db);
    batch.Write(std::make_tuple(DB_ISLOCK_BY_HASH, hash), *islock);
    if (islock->epoch != EPOCH_DEVELOP) {
        // (not cached: these are read through the epoch indexes, which are not)
        batch.Write(std::make_tuple(DB_HASH_BY_TXID_EPOCH, islock->txid, islock->epoch), hash);
        for (const auto& in : islock->inputs) {
            batch.Write(std::make_tuple(DB_HASH_BY_OUTPOINT_EPOCH, in, islock->epoch), hash);
        }
        db->WriteBatch(batch);
        islockCache.insert(hash, islock);
        m_has_epoch_locks = true;
        return;
    }
    batch.Write(std::make_tuple(DB_HASH_BY_TXID, islock->txid), hash);
    for (const auto& in : islock->inputs) {
        batch.Write(std::make_tuple(DB_HASH_BY_OUTPOINT, in), hash);
    }
    db->WriteBatch(batch);

    islockCache.insert(hash, islock);
    txidCache.insert(islock->txid, hash);
    for (const auto& in : islock->inputs) {
        outpointCache.insert(in, hash);
    }
}

void CInstantSendDb::RemoveInstantSendLock(CDBBatch& batch, const uint256& hash, const InstantSendLock& islock,
                                           bool keep_cache)
{
    AssertLockHeld(cs_db);

    batch.Erase(std::make_tuple(DB_ISLOCK_BY_HASH, hash));
    if (m_epochs) {
        // Another lock of the same epoch may have taken an index entry over from this one (a
        // forgotten lock is in nobody's way): only the entries that still name this lock go
        const auto erase_owned = [&](const auto& key) EXCLUSIVE_LOCKS_REQUIRED(cs_db) {
            uint256 indexed;
            if (db->Read(key, indexed) && indexed == hash) batch.Erase(key);
        };
        if (islock.epoch != EPOCH_DEVELOP) {
            erase_owned(std::make_tuple(DB_HASH_BY_TXID_EPOCH, islock.txid, islock.epoch));
            for (const auto& in : islock.inputs) {
                erase_owned(std::make_tuple(DB_HASH_BY_OUTPOINT_EPOCH, in, islock.epoch));
            }
            if (!keep_cache) islockCache.erase(hash);
            return;
        }
        erase_owned(std::make_tuple(DB_HASH_BY_TXID, islock.txid));
        for (const auto& in : islock.inputs) {
            erase_owned(std::make_tuple(DB_HASH_BY_OUTPOINT, in));
        }
        if (!keep_cache) EraseInstantSendLockCache(hash, islock);
        return;
    }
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
        // update DB about when an IS lock was mined
        for (const auto& islockHash : GetInstantSendLockHashesByTxidInternal(tx->GetHash())) {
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
        for (const auto& islockHash : GetInstantSendLockHashesByTxidInternal(tx->GetHash())) {
            RemoveInstantSendLockMined(batch, islockHash, pindexDisconnected->nHeight);
        }
    }
    if (batch.SizeEstimate() > 0) {
        db->WriteBatch(batch);
    }
}

std::vector<InstantSendLockPtr> CInstantSendDb::UnminedLocks() const
{
    LOCK(cs_db);
    Uint256HashSet mined;
    auto it = std::unique_ptr<CDBIterator>(db->NewIterator());
    auto mined_key = BuildInversedISLockKey(DB_MINED_BY_HEIGHT_AND_HASH, std::numeric_limits<int>::max(), uint256());
    for (it->Seek(mined_key); it->Valid(); it->Next()) {
        decltype(mined_key) key;
        if (!ReadInversedISLockKey(*it, DB_MINED_BY_HEIGHT_AND_HASH, key)) break;
        mined.insert(std::get<2>(key));
    }

    std::vector<InstantSendLockPtr> found;
    auto lock_key = std::make_tuple(std::string{DB_ISLOCK_BY_HASH}, uint256());
    for (it->Seek(lock_key); it->Valid(); it->Next()) {
        decltype(lock_key) key;
        if (!it->GetKey(key) || std::get<0>(key) != DB_ISLOCK_BY_HASH) break;
        const uint256& hash{std::get<1>(key)};
        if (mined.count(hash) > 0) continue;
        if (auto islock = GetInstantSendLockByHashInternal(hash, false)) found.push_back(std::move(islock));
    }
    return found;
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
    if (!txidCache.get(txid, islockHash)) {
        if (!db->Read(std::make_tuple(DB_HASH_BY_TXID, txid), islockHash)) {
            return {};
        }
        txidCache.insert(txid, islockHash);
    }
    return islockHash;
}

template <typename Key>
std::vector<uint256> CInstantSendDb::GetEpochLockHashes(std::string_view prefix, const Key& key) const
{
    AssertLockHeld(cs_db);
    std::vector<uint256> result;
    if (!m_epochs || !m_has_epoch_locks) return result;
    auto it = std::unique_ptr<CDBIterator>(db->NewIterator());
    for (it->Seek(std::make_tuple(std::string{prefix}, key, uint32_t{0})); it->Valid(); it->Next()) {
        // (the prefix first: the keys that follow these are shorter)
        std::pair<std::string, Key> head;
        if (!it->GetKey(head) || head.first != prefix || head.second != key) break;
        uint256 hash;
        if (it->GetValue(hash)) result.push_back(hash);
    }
    return result;
}

std::vector<uint256> CInstantSendDb::GetInstantSendLockHashesByTxidInternal(const uint256& txid) const
{
    AssertLockHeld(cs_db);
    std::vector<uint256> result;
    if (const uint256 hash{GetInstantSendLockHashByTxidInternal(txid)}; !hash.IsNull()) result.push_back(hash);
    for (const auto& hash : GetEpochLockHashes(DB_HASH_BY_TXID_EPOCH, txid)) result.push_back(hash);
    return result;
}

std::vector<InstantSendLockPtr> CInstantSendDb::GetInstantSendLocksByTxid(const uint256& txid) const
{
    LOCK(cs_db);
    std::vector<InstantSendLockPtr> result;
    for (const auto& hash : GetInstantSendLockHashesByTxidInternal(txid)) {
        if (auto islock{GetInstantSendLockByHashInternal(hash)}) result.push_back(std::move(islock));
    }
    return result;
}

std::vector<InstantSendLockPtr> CInstantSendDb::GetInstantSendLocksByInput(const COutPoint& outpoint) const
{
    std::vector<InstantSendLockPtr> result;
    if (auto islock{GetInstantSendLockByInput(outpoint)}) result.push_back(std::move(islock));
    LOCK(cs_db);
    for (const auto& hash : GetEpochLockHashes(DB_HASH_BY_OUTPOINT_EPOCH, outpoint)) {
        if (auto islock{GetInstantSendLockByHashInternal(hash)}) result.push_back(std::move(islock));
    }
    return result;
}

std::vector<std::pair<uint256, InstantSendLockPtr>> CInstantSendDb::GetAllInstantSendLocks() const
{
    LOCK(cs_db);
    std::vector<std::pair<uint256, InstantSendLockPtr>> result;
    auto it = std::unique_ptr<CDBIterator>(db->NewIterator());
    auto key = std::make_tuple(std::string{DB_ISLOCK_BY_HASH}, uint256());
    for (it->Seek(key); it->Valid(); it->Next()) {
        decltype(key) cur;
        if (!it->GetKey(cur) || std::get<0>(cur) != DB_ISLOCK_BY_HASH) break;
        if (auto islock{GetInstantSendLockByHashInternal(std::get<1>(cur))}) result.emplace_back(std::get<1>(cur), std::move(islock));
    }
    return result;
}

void CInstantSendDb::RemoveInstantSendLockAlone(const uint256& hash, const InstantSendLock& islock, int nHeight)
{
    LOCK(cs_db);
    CDBBatch batch(*db);
    if (GetInstantSendLockByHashInternal(hash, /*use_cache=*/false)) {
        RemoveInstantSendLock(batch, hash, islock, /*keep_cache=*/false);
    }
    EraseInstantSendLockCache(hash, islock);
    // (so that it is not asked for again: see KnownInstantSendLock)
    WriteInstantSendLockArchived(batch, hash, nHeight);
    db->WriteBatch(batch);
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
        if (!db->Read(std::make_tuple(DB_HASH_BY_OUTPOINT, outpoint), islockHash)) {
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
    auto firstKey = std::make_tuple(std::string{DB_HASH_BY_OUTPOINT}, COutPoint(parent, 0));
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
    if (!m_epochs || !m_has_epoch_locks) return result;

    for (it->Seek(std::make_tuple(std::string{DB_HASH_BY_OUTPOINT_EPOCH}, COutPoint(parent, 0), uint32_t{0})); it->Valid(); it->Next()) {
        std::pair<std::string, COutPoint> head;
        uint256 islockHash;
        if (!it->GetKey(head) || head.first != DB_HASH_BY_OUTPOINT_EPOCH || head.second.hash != parent || !it->GetValue(islockHash)) {
            break;
        }
        result.emplace_back(islockHash);
    }
    return result;
}

std::vector<uint256> CInstantSendDb::RemoveChainedInstantSendLocks(const uint256& islockHash,
                                                                   const InstantSendLock& islock, int nHeight)
{
    LOCK(cs_db);
    std::vector<uint256> result;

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
            result.emplace_back(childIslockHash);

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
    result.emplace_back(islockHash);

    db->WriteBatch(batch);

    return result;
}
} // namespace instantsend
