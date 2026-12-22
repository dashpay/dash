// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/signing.h>

#include <llmq/commitment.h>
#include <llmq/params.h>
#include <llmq/quorumsman.h>
#include <llmq/signhash.h>

#include <bls/bls.h>
#include <compat/endian.h>
#include <consensus/params.h>
#include <dbwrapper.h>
#include <evo/evochainstate.h>
#include <evo/snapshot_types.h>
#include <llmq/quorums.h>
#include <llmq/types.h>
#include <logging.h>
#include <net_types.h>
#include <protocol.h>
#include <saltedhasher.h>
#include <streams.h>
#include <sync.h>
#include <uint256.h>
#include <unordered_lru_cache.h>
#include <util/fs.h>
#include <util/time.h>
#include <validation.h>

#include <algorithm>
#include <exception>
#include <initializer_list>
#include <optional>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace llmq
{
namespace {
// Cleanup holds cs_write, which writers of new recovered sigs wait on, so each pass examines a bounded
// number of index entries. Expiry indexes erase every examined entry; the next pass resumes there.
constexpr size_t MAX_CLEANUP_ENTRIES{1000};
} // namespace

CRecoveredSigsDb::CRecoveredSigsDb(Consensus::LLMQType llmq_type_platform, const util::DbWrapperParams& db_params) :
    m_llmq_type_platform{llmq_type_platform},
    db{util::MakeDbWrapper({db_params.path / "llmq" / "recsigdb", db_params.memory, db_params.wipe, /*cache_size=*/8 << 20, db_params.options})}
{
}

CRecoveredSigsDb::~CRecoveredSigsDb() = default;

bool CRecoveredSigsDb::HasRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash) const
{
    if (llmqType == m_llmq_type_platform) {
        if (db->Exists(std::make_tuple(std::string("rs_m"), llmqType, id, msgHash))) {
            return true;
        }
    } else if (!HasRecoveredSigForId(llmqType, id)) {
        return false;
    }
    auto k = std::make_tuple(std::string("rs_r"), llmqType, id, msgHash);
    return db->Exists(k);
}

bool CRecoveredSigsDb::HasRecoveredSigForId(Consensus::LLMQType llmqType, const uint256& id) const
{
    auto cacheKey = std::make_pair(llmqType, id);
    bool ret;
    uint64_t writes_done;
    {
        LOCK(cs_cache);
        if (hasSigForIdCache.get(cacheKey, ret)) {
            return ret;
        }
        writes_done = m_writes_done;
    }


    auto k = std::make_tuple(std::string("rs_r"), llmqType, id);
    ret = db->Exists(k);

    LOCK(cs_cache);
    if (CanCache(writes_done)) hasSigForIdCache.insert(cacheKey, ret);
    return ret;
}

bool CRecoveredSigsDb::HasRecoveredSigForSession(const uint256& signHash) const
{
    bool ret;
    uint64_t writes_done;
    {
        LOCK(cs_cache);
        if (hasSigForSessionCache.get(signHash, ret)) {
            return ret;
        }
        writes_done = m_writes_done;
    }

    auto k = std::make_tuple(std::string("rs_s"), signHash);
    ret = db->Exists(k);

    LOCK(cs_cache);
    if (CanCache(writes_done)) hasSigForSessionCache.insert(signHash, ret);
    return ret;
}

bool CRecoveredSigsDb::HasRecoveredSigForHash(const uint256& hash) const
{
    bool ret;
    uint64_t writes_done;
    {
        LOCK(cs_cache);
        if (hasSigForHashCache.get(hash, ret)) {
            return ret;
        }
        writes_done = m_writes_done;
    }

    auto k = std::make_tuple(std::string("rs_h"), hash);
    ret = db->Exists(k);

    LOCK(cs_cache);
    if (CanCache(writes_done)) hasSigForHashCache.insert(hash, ret);
    return ret;
}

bool CRecoveredSigsDb::ReadRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, CRecoveredSig& ret) const
{
    auto k = std::make_tuple(std::string("rs_r"), llmqType, id);

    DataStream ds{};
    if (!db->ReadDataStream(k, ds)) {
        return false;
    }

    try {
        ret.Unserialize(ds);
        return true;
    } catch (std::exception&) {
        return false;
    }
}

bool CRecoveredSigsDb::GetRecoveredSigByHash(const uint256& hash, CRecoveredSig& ret) const
{
    if (db->Read(std::make_pair(std::string("rs_p"), hash), ret)) {
        return true;
    }
    auto k1 = std::make_tuple(std::string("rs_h"), hash);
    std::pair<Consensus::LLMQType, uint256> k2;
    if (!db->Read(k1, k2)) {
        return false;
    }

    return ReadRecoveredSig(k2.first, k2.second, ret);
}

bool CRecoveredSigsDb::GetRecoveredSigById(Consensus::LLMQType llmqType, const uint256& id, CRecoveredSig& ret) const
{
    if (!HasRecoveredSigForId(llmqType, id)) {
        return false;
    }
    return ReadRecoveredSig(llmqType, id, ret);
}

bool CRecoveredSigsDb::GetRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash,
                                       CRecoveredSig& ret) const
{
    if (llmqType == m_llmq_type_platform) {
        uint256 hash;
        if (db->Read(std::make_tuple(std::string("rs_m"), llmqType, id, msgHash), hash)) {
            return GetRecoveredSigByHash(hash, ret);
        }
        // Retain access to signatures written before Platform records were keyed by message.
    } else if (!HasRecoveredSigForId(llmqType, id)) {
        return false;
    }
    return ReadRecoveredSig(llmqType, id, ret) && ret.getMsgHash() == msgHash;
}

template <typename DropCached>
void CRecoveredSigsDb::CommitBatch(CDBBatch& batch, DropCached&& drop_cached)
{
    AssertLockHeld(cs_write);
    {
        LOCK(cs_cache);
        m_write_in_progress = true;
        drop_cached();
    }
    db->WriteBatch(batch);
    LOCK(cs_cache);
    m_write_in_progress = false;
    ++m_writes_done;
}

void CRecoveredSigsDb::WriteRecoveredSig(const llmq::CRecoveredSig& recSig)
{
    LOCK(cs_write);
    CDBBatch batch(*db);

    uint32_t curTime = GetTime<std::chrono::seconds>().count();

    if (recSig.getLlmqType() == m_llmq_type_platform) {
        // Keep each Platform message independently: arrival order does not establish freshness.
        batch.Write(std::make_pair(std::string("rs_p"), recSig.GetHash()), recSig);
        batch.Write(std::make_tuple(std::string("rs_m"), recSig.getLlmqType(), recSig.getId(), recSig.getMsgHash()),
                    recSig.GetHash());
        batch.Write(std::make_tuple(std::string("rs_u"), htobe32_internal(curTime), recSig.GetHash()), uint8_t{1});
    } else {
        // Keep the by-id record and its message/time index together for non-Platform quorums.
        batch.Write(std::make_tuple(std::string("rs_r"), recSig.getLlmqType(), recSig.getId()), recSig);
        batch.Write(std::make_tuple(std::string("rs_r"), recSig.getLlmqType(), recSig.getId(), recSig.getMsgHash()),
                    curTime);
        batch.Write(std::make_tuple(std::string("rs_t"), htobe32_internal(curTime), recSig.getLlmqType(), recSig.getId()),
                    uint8_t{1});
    }

    // store by object hash
    auto k3 = std::make_tuple(std::string("rs_h"), recSig.GetHash());
    batch.Write(k3, std::make_tuple(recSig.getLlmqType(), recSig.getId(), curTime));

    // store by signHash
    auto signHash = recSig.buildSignHash();
    auto k4 = std::make_tuple(std::string("rs_s"), signHash.Get());
    batch.Write(k4, curTime);
    for (const auto& [prefix, hash] :
         {std::make_pair(std::string("rs_h"), recSig.GetHash()), std::make_pair(std::string("rs_s"), signHash.Get())}) {
        batch.Write(std::make_tuple(std::string("rs_e"), htobe32_internal(curTime), prefix, hash), uint8_t{1});
    }

    const auto idKey = std::make_pair(recSig.getLlmqType(), recSig.getId());
    CommitBatch(batch, [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_cache) {
        hasSigForIdCache.erase(idKey);
        hasSigForSessionCache.erase(signHash.Get());
        hasSigForHashCache.erase(recSig.GetHash());
    });

    LOCK(cs_cache);
    if (recSig.getLlmqType() != m_llmq_type_platform) {
        hasSigForIdCache.insert(idKey, true);
    }
    hasSigForSessionCache.insert(signHash.Get(), true);
    hasSigForHashCache.insert(recSig.GetHash(), true);
}

static void EraseRecoveredSig(CDBBatch& batch, Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash)
{
    batch.Erase(std::make_tuple(std::string("rs_r"), llmqType, id));
    batch.Erase(std::make_tuple(std::string("rs_r"), llmqType, id, msgHash));
}

// Remove the recovered sig itself and all keys required to get from id -> recSig
// This will leave the byHash and signHash key in-place so that HasRecoveredSigForHash /
// late-share filtering still returns true
void CRecoveredSigsDb::TruncateRecoveredSig(Consensus::LLMQType llmqType, const uint256& id)
{
    LOCK(cs_write);
    CRecoveredSig recSig;
    if (!HasRecoveredSigForId(llmqType, id) || !ReadRecoveredSig(llmqType, id, recSig)) {
        return;
    }
    CDBBatch batch(*db);
    EraseRecoveredSig(batch, llmqType, id, recSig.getMsgHash());
    const auto cacheKey = std::make_pair(llmqType, id);
    CommitBatch(batch, [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_cache) { hasSigForIdCache.erase(cacheKey); });
    WITH_LOCK(cs_cache, hasSigForIdCache.insert(cacheKey, false));
}

void CRecoveredSigsDb::CleanupOldPlatformSigs(int64_t maxAge)
{
    AssertLockHeld(cs_write);
    std::unique_ptr<CDBIterator> cursor(db->NewIterator());
    auto start = std::make_tuple(std::string("rs_u"), uint32_t{0}, uint256{});
    const auto end_time = static_cast<uint32_t>(GetTime<std::chrono::seconds>().count() - maxAge);
    CDBBatch batch(*db);
    cursor->Seek(start);
    for (size_t examined{0}; examined < MAX_CLEANUP_ENTRIES && cursor->Valid(); ++examined, cursor->Next()) {
        decltype(start) key;
        if (!cursor->GetKey(key) || std::get<0>(key) != "rs_u" || be32toh_internal(std::get<1>(key)) >= end_time) break;
        const auto& hash = std::get<2>(key);
        CRecoveredSig rec_sig;
        if (db->Read(std::make_pair(std::string("rs_p"), hash), rec_sig)) {
            batch.Erase(std::make_pair(std::string("rs_p"), hash));
            batch.Erase(std::make_tuple(std::string("rs_m"), rec_sig.getLlmqType(), rec_sig.getId(), rec_sig.getMsgHash()));
        }
        batch.Erase(key);
        if (batch.SizeEstimate() >= (1 << 24)) {
            db->WriteBatch(batch);
            batch.Clear();
        }
    }
    db->WriteBatch(batch);
}

namespace {
struct RecoveredSigMarker {
    std::pair<Consensus::LLMQType, uint256> owner{};
    std::optional<uint32_t> time;
};

std::optional<RecoveredSigMarker> ReadRecoveredSigMarker(const CDBWrapper& db, const std::string& prefix, const uint256& hash)
{
    DataStream value{};
    if (!db.ReadDataStream(std::make_pair(prefix, hash), value)) return std::nullopt;
    RecoveredSigMarker marker;
    try {
        if (prefix == "rs_h") {
            value >> marker.owner;
            if (value.empty()) return marker;
        } else if (prefix == "rs_s") {
            if (value.size() == 1) {
                uint8_t legacy;
                value >> legacy;
                return legacy == 1 ? std::optional{marker} : std::nullopt;
            }
        } else {
            return std::nullopt;
        }
        if (value.size() != sizeof(uint32_t)) return std::nullopt;
        uint32_t time;
        value >> time;
        marker.time = time;
        return marker;
    } catch (const std::exception&) {
        return std::nullopt;
    }
}
} // namespace

void CRecoveredSigsDb::MigrateLegacyMarkers(const std::string& prefix)
{
    AssertLockHeld(cs_write);
    const auto resume = m_legacy_scan_resume.find(prefix);
    if (resume == m_legacy_scan_resume.end()) return;
    std::unique_ptr<CDBIterator> cursor{db->NewIterator()};
    auto start = std::make_pair(prefix, resume->second);
    cursor->Seek(start);
    CDBBatch batch(*db);
    const uint32_t now = GetTime<std::chrono::seconds>().count();
    for (size_t examined{0}; examined < MAX_CLEANUP_ENTRIES && cursor->Valid(); ++examined, cursor->Next()) {
        decltype(start) key;
        if (!cursor->GetKey(key) || key.first != prefix) break;
        const auto marker = ReadRecoveredSigMarker(*db, prefix, key.second);
        if (!marker || marker->time) continue;
        // Uncorrelated legacy session markers have no recoverable age; retain one grace interval.
        if (prefix == "rs_h") {
            batch.Write(key, std::make_tuple(marker->owner.first, marker->owner.second, now));
        } else {
            batch.Write(key, now);
        }
        batch.Write(std::make_tuple(std::string("rs_e"), htobe32_internal(now), prefix, key.second), uint8_t{1});
    }
    decltype(start) next;
    if (cursor->Valid() && cursor->GetKey(next) && next.first == prefix) {
        resume->second = next.second;
    } else {
        m_legacy_scan_resume.erase(resume);
    }
    db->WriteBatch(batch);
}

void CRecoveredSigsDb::CleanupOldMarkers(int64_t maxAge)
{
    AssertLockHeld(cs_write);
    std::unique_ptr<CDBIterator> cursor{db->NewIterator()};
    auto start = std::make_tuple(std::string("rs_e"), uint32_t{0}, std::string{}, uint256{});
    const auto end_time = static_cast<uint32_t>(GetTime<std::chrono::seconds>().count() - maxAge);
    CDBBatch batch(*db);
    std::vector<uint256> expired_hashes, expired_sessions;
    const auto commit = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_write, !cs_cache) {
        CommitBatch(batch, [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_cache) {
            for (const auto& hash : expired_hashes) {
                hasSigForHashCache.erase(hash);
            }
            for (const auto& hash : expired_sessions) {
                hasSigForSessionCache.erase(hash);
            }
        });
        batch.Clear();
        expired_hashes.clear();
        expired_sessions.clear();
    };
    cursor->Seek(start);
    for (size_t examined{0}; examined < MAX_CLEANUP_ENTRIES && cursor->Valid(); ++examined, cursor->Next()) {
        decltype(start) key;
        if (!cursor->GetKey(key) || std::get<0>(key) != "rs_e" || be32toh_internal(std::get<1>(key)) >= end_time) break;
        const auto& prefix = std::get<2>(key);
        const auto& hash = std::get<3>(key);
        const auto marker = ReadRecoveredSigMarker(*db, prefix, hash);
        if (marker && marker->time == be32toh_internal(std::get<1>(key))) {
            batch.Erase(std::make_pair(prefix, hash));
            if (prefix == "rs_h") expired_hashes.push_back(hash);
            if (prefix == "rs_s") expired_sessions.push_back(hash);
        }
        batch.Erase(key);
        if (batch.SizeEstimate() >= (1 << 24)) commit();
    }
    commit();
}

void CRecoveredSigsDb::CleanupOldRecoveredSigs(int64_t maxAge)
{
    LOCK(cs_write);
    MigrateLegacyMarkers("rs_h");
    MigrateLegacyMarkers("rs_s");
    CleanupOldMarkers(maxAge);
    CleanupOldPlatformSigs(maxAge);
    std::unique_ptr<CDBIterator> cursor{db->NewIterator()};
    auto start = std::make_tuple(std::string("rs_t"), uint32_t{0}, static_cast<Consensus::LLMQType>(0), uint256{});
    const auto end_time = static_cast<uint32_t>(GetTime<std::chrono::seconds>().count() - maxAge);
    CDBBatch batch(*db);
    std::vector<std::pair<Consensus::LLMQType, uint256>> expired_ids;
    const auto commit = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_write, !cs_cache) {
        CommitBatch(batch, [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_cache) {
            for (const auto& expired_id : expired_ids) {
                hasSigForIdCache.erase(expired_id);
            }
        });
        batch.Clear();
        expired_ids.clear();
    };
    size_t removed{0};
    cursor->Seek(start);
    for (size_t examined{0}; examined < MAX_CLEANUP_ENTRIES && cursor->Valid(); ++examined, cursor->Next()) {
        decltype(start) key;
        if (!cursor->GetKey(key) || std::get<0>(key) != "rs_t" || be32toh_internal(std::get<1>(key)) >= end_time) break;
        const auto type = std::get<2>(key);
        const auto& id = std::get<3>(key);
        CRecoveredSig rec_sig;
        uint32_t write_time;
        if (ReadRecoveredSig(type, id, rec_sig) &&
            db->Read(std::make_tuple(std::string("rs_r"), type, id, rec_sig.getMsgHash()), write_time) &&
            write_time == be32toh_internal(std::get<1>(key))) {
            EraseRecoveredSig(batch, type, id, rec_sig.getMsgHash());
            expired_ids.emplace_back(type, id);
            ++removed;
        }
        batch.Erase(key);
        if (batch.SizeEstimate() >= (1 << 24)) commit();
    }
    commit();
    LogPrint(BCLog::LLMQ, "CRecoveredSigsDb::%s -- deleted %d entries\n", __func__, removed);
}

bool CRecoveredSigsDb::HasVotedOnId(Consensus::LLMQType llmqType, const uint256& id) const
{
    auto k = std::make_tuple(std::string("rs_v"), llmqType, id);
    return db->Exists(k);
}

bool CRecoveredSigsDb::GetVoteForId(Consensus::LLMQType llmqType, const uint256& id, uint256& msgHashRet) const
{
    auto k = std::make_tuple(std::string("rs_v"), llmqType, id);
    return db->Read(k, msgHashRet);
}

void CRecoveredSigsDb::WriteVoteForId(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash)
{
    auto k1 = std::make_tuple(std::string("rs_v"), llmqType, id);
    auto k2 = std::make_tuple(std::string("rs_vt"), htobe32_internal(GetTime<std::chrono::seconds>().count()), llmqType, id);

    CDBBatch batch(*db);
    batch.Write(k1, msgHash);
    batch.Write(k2, static_cast<uint8_t>(1));

    db->WriteBatch(batch);
}

void CRecoveredSigsDb::CleanupOldVotes(int64_t maxAge)
{
    std::unique_ptr<CDBIterator> pcursor(db->NewIterator());

    auto start = std::make_tuple(std::string("rs_vt"), static_cast<uint32_t>(0), static_cast<Consensus::LLMQType>(0), uint256());
    uint32_t endTime = static_cast<uint32_t>(GetTime<std::chrono::seconds>().count() - maxAge);
    pcursor->Seek(start);

    CDBBatch batch(*db);
    size_t cnt = 0;
    while (pcursor->Valid()) {
        decltype(start) k;

        if (!pcursor->GetKey(k) || std::get<0>(k) != "rs_vt") {
            break;
        }
        if (be32toh_internal(std::get<1>(k)) >= endTime) {
            break;
        }

        Consensus::LLMQType llmqType = std::get<2>(k);
        const uint256& id = std::get<3>(k);

        batch.Erase(k);
        batch.Erase(std::make_tuple(std::string("rs_v"), llmqType, id));

        cnt++;

        pcursor->Next();
    }
    pcursor.reset();

    if (cnt == 0) {
        return;
    }

    db->WriteBatch(batch);

    LogPrint(BCLog::LLMQ, "CRecoveredSigsDb::%d -- deleted %d entries\n", __func__, cnt);
}

//////////////////

CSigningManager::CSigningManager(const ChainstateManager& chainman, const util::DbWrapperParams& db_params,
                                 int64_t max_recsigs_age) :
    db{chainman.GetConsensus().llmqTypePlatform, db_params},
    m_chainman{chainman},
    m_max_recsigs_age{max_recsigs_age}
{
}

CSigningManager::~CSigningManager() = default;

bool CSigningManager::AlreadyHave(const CInv& inv) const
{
    if (inv.type != MSG_QUORUM_RECOVERED_SIG) {
        return false;
    }
    {
        LOCK(cs_pending);
        if (pendingReconstructedRecoveredSigs.count(inv.hash)) {
            return true;
        }
    }

    return db.HasRecoveredSigForHash(inv.hash);
}

bool CSigningManager::GetRecoveredSigForGetData(const uint256& hash, CRecoveredSig& ret) const
{
    if (!db.GetRecoveredSigByHash(hash, ret)) {
        return false;
    }
    try {
        // we don't want to propagate sigs from inactive quorums
        return IsQuorumActive(ret.getLlmqType(), *m_chainman.ActiveEvo().qman, ret.getQuorumHash());
    } catch (const evo::LocalStateError&) {
        // Nor those of quorums a snapshot chainstate cannot scan for.
        return false;
    }
}

void CSigningManager::VerifyAndProcessRecoveredSig(NodeId from, std::shared_ptr<CRecoveredSig> recoveredSig)
{
    auto llmq_type = recoveredSig->getLlmqType();
    const uint256& quorum_hash = recoveredSig->getQuorumHash();

    // Cheap gate first: GetQuorum can rebuild an arbitrary historical quorum on a cache miss,
    // so don't let an unsolicited QSIGREC force that work for an inactive hash.
    if (!IsQuorumActive(llmq_type, *m_chainman.ActiveEvo().qman, quorum_hash)) {
        return;
    }

    // It's important to only skip seen *valid* sig shares here. See comment for CBatchedSigShare
    // We don't receive recovered sigs in batches, but we do batched verification per node on these
    if (db.HasRecoveredSigForHash(recoveredSig->GetHash())) {
        return;
    }

    auto quorum = m_chainman.ActiveEvo().qman->GetQuorum(llmq_type, quorum_hash);
    if (!quorum) {
        // Active per ScanQuorums but no longer materializable (e.g. reorg); not peer-controlled, so no score.
        LogPrint(BCLog::LLMQ, "CSigningManager::%s -- quorum %s not found\n", __func__,
                 quorum_hash.ToString());
        return;
    }

    LogPrint(BCLog::LLMQ, "CSigningManager::%s -- signHash=%s, id=%s, msgHash=%s, node=%d\n", __func__,
             recoveredSig->buildSignHash().ToString(), recoveredSig->getId().ToString(), recoveredSig->getMsgHash().ToString(), from);

    LOCK(cs_pending);
    if (pendingReconstructedRecoveredSigs.count(recoveredSig->GetHash())) {
        // no need to perform full verification
        LogPrint(BCLog::LLMQ, "CSigningManager::%s -- already pending reconstructed sig, signHash=%s, id=%s, msgHash=%s, node=%d\n", __func__,
                 recoveredSig->buildSignHash().ToString(), recoveredSig->getId().ToString(), recoveredSig->getMsgHash().ToString(), from);
        return;
    }

    // Backpressure: bound the pending queue so a peer cannot enqueue faster than we drain and
    // exhaust memory. Drop silently (no misbehaviour) — verification is deferred to a single
    // worker thread, so an honest peer can legitimately outrun the drain during a burst.
    if (pendingRecoveredSigsCount >= MAX_PENDING_RECSIGS_TOTAL) {
        LogPrint(BCLog::LLMQ, "CSigningManager::%s -- global pending recovered sigs cap reached (%d), dropping sig from node=%d\n",
                 __func__, MAX_PENDING_RECSIGS_TOTAL, from);
        return;
    }
    if (auto it = pendingRecoveredSigs.find(from);
        it != pendingRecoveredSigs.end() && it->second.size() >= MAX_PENDING_RECSIGS_PER_NODE) {
        LogPrint(BCLog::LLMQ, "CSigningManager::%s -- per-node pending recovered sigs cap reached (%d), dropping sig from node=%d\n",
                 __func__, MAX_PENDING_RECSIGS_PER_NODE, from);
        return;
    }

    pendingRecoveredSigs[from].emplace_back(std::move(recoveredSig));
    ++pendingRecoveredSigsCount;
}

void CSigningManager::RemoveNode(NodeId node_id)
{
    LOCK(cs_pending);
    auto it = pendingRecoveredSigs.find(node_id);
    if (it == pendingRecoveredSigs.end()) {
        return;
    }
    pendingRecoveredSigsCount -= it->second.size();
    pendingRecoveredSigs.erase(it);
}

bool CSigningManager::CollectPendingRecoveredSigsToVerify(
    size_t maxUniqueSessions, std::unordered_map<NodeId, std::list<std::shared_ptr<const CRecoveredSig>>>& retSigShares,
    std::unordered_map<std::pair<Consensus::LLMQType, uint256>, CBLSPublicKey, StaticSaltedHasher>& ret_pubkeys)
{
    bool more_work{false};

    {
        LOCK(cs_pending);
        if (pendingRecoveredSigs.empty()) {
            return false;
        }

        std::unordered_set<std::pair<NodeId, uint256>, StaticSaltedHasher> uniqueSignHashes;
        size_t erasedCount{0};
        IterateNodesRandom(pendingRecoveredSigs, [&]() {
            return uniqueSignHashes.size() < maxUniqueSessions;
        }, [&](NodeId nodeId, std::list<std::shared_ptr<const CRecoveredSig>>& ns) {
            if (ns.empty()) {
                return false;
            }
            auto& recSig = *ns.begin();

            bool alreadyHave = db.HasRecoveredSigForHash(recSig->GetHash());
            if (!alreadyHave) {
                uniqueSignHashes.emplace(nodeId, recSig->buildSignHash().Get());
                retSigShares[nodeId].emplace_back(recSig);
            }
            ns.erase(ns.begin());
            ++erasedCount;
            return !ns.empty();
        }, rnd);
        pendingRecoveredSigsCount -= erasedCount;

        // Prune drained (now-empty) node entries so the map only holds nodes with pending sigs.
        // This keeps VerifyAndProcessRecoveredSig's global-cap check cheap and reclaims the queues
        // of disconnected nodes once drained, without waiting for them to be banned.
        std::erase_if(pendingRecoveredSigs, [](const auto& entry) { return entry.second.empty(); });

        if (retSigShares.empty()) {
            return false;
        }

        more_work = std::any_of(pendingRecoveredSigs.begin(), pendingRecoveredSigs.end(),
                                [](const auto& p) { return !p.second.empty(); }) ||
                    !pendingReconstructedRecoveredSigs.empty();
    }

    for (auto& [nodeId, v] : retSigShares) {
        for (auto it = v.begin(); it != v.end();) {
            const auto& recSig = *it;

            auto llmqType = recSig->getLlmqType();
            auto quorumKey = std::make_pair(recSig->getLlmqType(), recSig->getQuorumHash());
            if (!ret_pubkeys.count(quorumKey)) {
                llmq::CQuorumCPtr quorum;
                bool active{false};
                try {
                    quorum = m_chainman.ActiveEvo().qman->GetQuorum(llmqType, recSig->getQuorumHash());
                    active = quorum && IsQuorumActive(llmqType, *m_chainman.ActiveEvo().qman, quorum->qc->quorumHash);
                } catch (const evo::LocalStateError& e) {
                    // A snapshot chainstate cannot tell: the signature is dropped without a score.
                    LogPrint(BCLog::LLMQ, "CSigningManager::%s -- quorum %s cannot be checked: %s, node=%d\n", __func__,
                              recSig->getQuorumHash().ToString(), e.what(), nodeId);
                    it = v.erase(it);
                    continue;
                }
                if (!quorum) {
                    LogPrint(BCLog::LLMQ, "CSigningManager::%s -- quorum %s not found, node=%d\n", __func__,
                              recSig->getQuorumHash().ToString(), nodeId);
                    it = v.erase(it);
                    continue;
                }
                if (!active) {
                    LogPrint(BCLog::LLMQ, "CSigningManager::%s -- quorum %s not active anymore, node=%d\n", __func__,
                              recSig->getQuorumHash().ToString(), nodeId);
                    it = v.erase(it);
                    continue;
                }

                ret_pubkeys.emplace(quorumKey, quorum->qc->quorumPublicKey);
            }

            ++it;
        }
    }

    return more_work;
}

Uint256HashMap<std::shared_ptr<const CRecoveredSig>> CSigningManager::FetchPendingReconstructed()
{
    Uint256HashMap<std::shared_ptr<const CRecoveredSig>> tmp;
    WITH_LOCK(cs_pending, swap(tmp, pendingReconstructedRecoveredSigs));
    return tmp;
}

// signature must be verified already
bool CSigningManager::ProcessRecoveredSig(const std::shared_ptr<const CRecoveredSig>& recoveredSig)
{
    LOCK(cs_process);
    auto llmqType = recoveredSig->getLlmqType();

    if (db.HasRecoveredSigForHash(recoveredSig->GetHash())) {
        return false;
    }

    auto signHash = recoveredSig->buildSignHash();

    LogPrint(BCLog::LLMQ, "CSigningManager::%s -- valid recSig. signHash=%s, id=%s, msgHash=%s\n", __func__,
            signHash.ToString(), recoveredSig->getId().ToString(), recoveredSig->getMsgHash().ToString());

    if (llmqType == m_chainman.GetConsensus().llmqTypePlatform) {
        if (db.HasRecoveredSig(llmqType, recoveredSig->getId(), recoveredSig->getMsgHash())) return false;
    } else {
        CRecoveredSig otherRecoveredSig;
        if (db.GetRecoveredSigById(llmqType, recoveredSig->getId(), otherRecoveredSig)) {
            if (signHash.Get() != otherRecoveredSig.buildSignHash().Get()) {
                LogPrintf("CSigningManager::%s -- conflicting recoveredSig for signHash=%s, id=%s, msgHash=%s\n", __func__,
                          signHash.ToString(), recoveredSig->getId().ToString(), recoveredSig->getMsgHash().ToString());
            }
            return false;
        }
    }

    db.WriteRecoveredSig(*recoveredSig);
    WITH_LOCK(cs_pending, pendingReconstructedRecoveredSigs.erase(recoveredSig->GetHash()));

    return true;
}

std::vector<CRecoveredSigsListener*> CSigningManager::GetListeners() const
{
    LOCK(cs_listeners);
    return recoveredSigsListeners;
}

void CSigningManager::PushReconstructedRecoveredSig(const std::shared_ptr<const llmq::CRecoveredSig>& recoveredSig)
{
    LOCK(cs_pending);
    pendingReconstructedRecoveredSigs.emplace(std::piecewise_construct, std::forward_as_tuple(recoveredSig->GetHash()), std::forward_as_tuple(recoveredSig));
}

void CSigningManager::TruncateRecoveredSig(Consensus::LLMQType llmqType, const uint256& id)
{
    db.TruncateRecoveredSig(llmqType, id);
}

void CSigningManager::Cleanup()
{
    db.CleanupOldRecoveredSigs(m_max_recsigs_age);
    db.CleanupOldVotes(m_max_recsigs_age);
}

void CSigningManager::RegisterRecoveredSigsListener(CRecoveredSigsListener* l)
{
    LOCK(cs_listeners);
    recoveredSigsListeners.emplace_back(l);
}

void CSigningManager::UnregisterRecoveredSigsListener(CRecoveredSigsListener* l)
{
    LOCK(cs_listeners);
    auto itRem = std::remove(recoveredSigsListeners.begin(), recoveredSigsListeners.end(), l);
    recoveredSigsListeners.erase(itRem, recoveredSigsListeners.end());
}

bool CSigningManager::HasRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash) const
{
    return db.HasRecoveredSig(llmqType, id, msgHash);
}

bool CSigningManager::HasRecoveredSigForId(Consensus::LLMQType llmqType, const uint256& id) const
{
    return db.HasRecoveredSigForId(llmqType, id);
}

bool CSigningManager::HasRecoveredSigForSession(const uint256& signHash) const
{
    return db.HasRecoveredSigForSession(signHash);
}

bool CSigningManager::HasRecoveredSigForSigning(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash) const
{
    return llmqType == m_chainman.GetConsensus().llmqTypePlatform ? db.HasRecoveredSig(llmqType, id, msgHash)
                                                                  : db.HasRecoveredSigForId(llmqType, id);
}

bool CSigningManager::GetRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash,
                                      CRecoveredSig& retRecSig) const
{
    return db.GetRecoveredSig(llmqType, id, msgHash, retRecSig);
}

bool CSigningManager::GetRecoveredSigForId(Consensus::LLMQType llmqType, const uint256& id, CRecoveredSig& retRecSig) const
{
    return db.GetRecoveredSigById(llmqType, id, retRecSig);
}

bool CSigningManager::IsConflicting(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash) const
{
    if (llmqType == m_chainman.GetConsensus().llmqTypePlatform) return false;
    if (!db.HasRecoveredSigForId(llmqType, id)) {
        // no recovered sig present, so no conflict
        return false;
    }

    if (!db.HasRecoveredSig(llmqType, id, msgHash)) {
        // recovered sig is present, but not for the given msgHash. That's a conflict!
        return true;
    }

    // all good
    return false;
}

bool CSigningManager::GetVoteForId(Consensus::LLMQType llmqType, const uint256& id, uint256& msgHashRet) const
{
    return db.GetVoteForId(llmqType, id, msgHashRet);
}

SignHash CSigBase::buildSignHash() const { return SignHash(llmqType, quorumHash, id, msgHash); }


bool IsQuorumActive(Consensus::LLMQType llmqType, const CQuorumManager& qman, const uint256& quorumHash)
{
    // sig shares and recovered sigs are only accepted from recent/active quorums
    // we allow one more active quorum as specified in consensus, as otherwise there is a small window where things could
    // fail while we are on the brink of a new quorum
    const auto& llmq_params_opt = qman.GetConsensus().GetLLMQ(llmqType);
    if (!llmq_params_opt.has_value()) {
        return false;
    }
    auto quorums = qman.ScanQuorums(llmqType, llmq_params_opt->keepOldConnections);
    return std::ranges::any_of(quorums, [&quorumHash](const auto& q) { return q->qc->quorumHash == quorumHash; });
}

} // namespace llmq
