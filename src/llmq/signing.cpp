// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/signing.h>

#include <llmq/commitment.h>
#include <llmq/params.h>
#include <llmq/quorumsman.h>
#include <llmq/signhash.h>
#include <llmq/utils.h>

#include <chainparams.h>
#include <common/system.h>
#include <dbwrapper.h>
#include <evo/deterministicmns.h>
#include <evo/evochainstate.h>
#include <streams.h>
#include <validation.h>

#include <algorithm>
#include <optional>
#include <ranges>
#include <unordered_map>
#include <unordered_set>

namespace llmq
{
namespace {
// Cleanup holds cs_cache, which lookups under cs_main wait on, so each pass examines a bounded
// number of index entries. Expiry indexes erase every examined entry; the next pass resumes there.
constexpr size_t MAX_CLEANUP_ENTRIES{1000};
} // namespace

CRecoveredSigsDb::CRecoveredSigsDb(const util::DbWrapperParams& db_params) :
    db{util::MakeDbWrapper({db_params.path / "llmq" / "recsigdb", db_params.memory, db_params.wipe, /*cache_size=*/8 << 20, db_params.options})}
{
}

CRecoveredSigsDb::~CRecoveredSigsDb() = default;

bool CRecoveredSigsDb::HasRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash) const
{
    if (Params().GetConsensus().IsPlatformType(llmqType) &&
        db->Exists(std::make_tuple(std::string("rs_m"), llmqType, id, msgHash))) {
        return true;
    }
    auto k = std::make_tuple(std::string("rs_r"), llmqType, id, msgHash);
    return db->Exists(k);
}

bool CRecoveredSigsDb::HasRecoveredSigForId(Consensus::LLMQType llmqType, const uint256& id) const
{
    auto cacheKey = std::make_pair(llmqType, id);
    LOCK(cs_cache);
    bool ret;
    if (hasSigForIdCache.get(cacheKey, ret)) {
        return ret;
    }


    auto k = std::make_tuple(std::string("rs_r"), llmqType, id);
    ret = db->Exists(k);

    hasSigForIdCache.insert(cacheKey, ret);
    return ret;
}

bool CRecoveredSigsDb::HasRecoveredSigForSession(const uint256& signHash) const
{
    LOCK(cs_cache);
    bool ret;
    if (hasSigForSessionCache.get(signHash, ret)) {
        return ret;
    }

    auto k = std::make_tuple(std::string("rs_s"), signHash);
    ret = db->Exists(k);

    hasSigForSessionCache.insert(signHash, ret);
    return ret;
}

bool CRecoveredSigsDb::HasRecoveredSigForHash(const uint256& hash) const
{
    LOCK(cs_cache);
    bool ret;
    if (hasSigForHashCache.get(hash, ret)) {
        return ret;
    }

    auto k = std::make_tuple(std::string("rs_h"), hash);
    ret = db->Exists(k);

    hasSigForHashCache.insert(hash, ret);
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
    return ReadRecoveredSig(llmqType, id, ret);
}

bool CRecoveredSigsDb::GetRecoveredSig(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash,
                                       CRecoveredSig& ret) const
{
    if (Params().GetConsensus().IsPlatformType(llmqType)) {
        uint256 hash;
        if (db->Read(std::make_tuple(std::string("rs_m"), llmqType, id, msgHash), hash)) {
            return GetRecoveredSigByHash(hash, ret);
        }
        // Retain access to signatures written before Platform records were keyed by message.
    }
    return ReadRecoveredSig(llmqType, id, ret) && ret.getMsgHash() == msgHash;
}

void CRecoveredSigsDb::WriteRecoveredSig(const llmq::CRecoveredSig& recSig)
{
    LOCK(cs_cache);
    CDBBatch batch(*db);

    uint32_t curTime = GetTime<std::chrono::seconds>().count();

    if (Params().GetConsensus().IsPlatformType(recSig.getLlmqType())) {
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

    db->WriteBatch(batch);

    if (!Params().GetConsensus().IsPlatformType(recSig.getLlmqType())) {
        hasSigForIdCache.insert(std::make_pair(recSig.getLlmqType(), recSig.getId()), true);
    }
    hasSigForSessionCache.insert(signHash.Get(), true);
    hasSigForHashCache.insert(recSig.GetHash(), true);
}

void CRecoveredSigsDb::RemoveRecoveredSig(CDBBatch& batch, Consensus::LLMQType llmqType, const uint256& id)
{
    AssertLockHeld(cs_cache);
    CRecoveredSig recSig;
    if (!ReadRecoveredSig(llmqType, id, recSig)) return;
    batch.Erase(std::make_tuple(std::string("rs_r"), llmqType, id));
    batch.Erase(std::make_tuple(std::string("rs_r"), llmqType, id, recSig.getMsgHash()));
    hasSigForIdCache.erase(std::make_pair(llmqType, id));
}

// Remove the recovered sig itself and all keys required to get from id -> recSig
// This will leave the byHash and signHash key in-place so that HasRecoveredSigForHash /
// late-share filtering still returns true
void CRecoveredSigsDb::TruncateRecoveredSig(Consensus::LLMQType llmqType, const uint256& id)
{
    LOCK(cs_cache);
    CDBBatch batch(*db);
    RemoveRecoveredSig(batch, llmqType, id);
    db->WriteBatch(batch);
}

void CRecoveredSigsDb::CleanupOldPlatformSigs(int64_t maxAge)
{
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
    AssertLockHeld(cs_cache);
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
    AssertLockHeld(cs_cache);
    std::unique_ptr<CDBIterator> cursor{db->NewIterator()};
    auto start = std::make_tuple(std::string("rs_e"), uint32_t{0}, std::string{}, uint256{});
    const auto end_time = static_cast<uint32_t>(GetTime<std::chrono::seconds>().count() - maxAge);
    CDBBatch batch(*db);
    cursor->Seek(start);
    for (size_t examined{0}; examined < MAX_CLEANUP_ENTRIES && cursor->Valid(); ++examined, cursor->Next()) {
        decltype(start) key;
        if (!cursor->GetKey(key) || std::get<0>(key) != "rs_e" || be32toh_internal(std::get<1>(key)) >= end_time) break;
        const auto& prefix = std::get<2>(key);
        const auto& hash = std::get<3>(key);
        const auto marker = ReadRecoveredSigMarker(*db, prefix, hash);
        if (marker && marker->time == be32toh_internal(std::get<1>(key))) {
            batch.Erase(std::make_pair(prefix, hash));
            if (prefix == "rs_h") hasSigForHashCache.erase(hash);
            if (prefix == "rs_s") hasSigForSessionCache.erase(hash);
        }
        batch.Erase(key);
        if (batch.SizeEstimate() >= (1 << 24)) {
            db->WriteBatch(batch);
            batch.Clear();
        }
    }
    db->WriteBatch(batch);
}

void CRecoveredSigsDb::CleanupOldRecoveredSigs(int64_t maxAge)
{
    LOCK(cs_cache);
    MigrateLegacyMarkers("rs_h");
    MigrateLegacyMarkers("rs_s");
    CleanupOldMarkers(maxAge);
    CleanupOldPlatformSigs(maxAge);
    std::unique_ptr<CDBIterator> cursor{db->NewIterator()};
    auto start = std::make_tuple(std::string("rs_t"), uint32_t{0}, static_cast<Consensus::LLMQType>(0), uint256{});
    const auto end_time = static_cast<uint32_t>(GetTime<std::chrono::seconds>().count() - maxAge);
    CDBBatch batch(*db);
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
            RemoveRecoveredSig(batch, type, id);
            ++removed;
        }
        batch.Erase(key);
        if (batch.SizeEstimate() >= (1 << 24)) {
            db->WriteBatch(batch);
            batch.Clear();
        }
    }
    db->WriteBatch(batch);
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

void CRecoveredSigsDb::EraseVotesFor(Consensus::LLMQType llmqType, const Uint256HashMap<uint256>& msg_hash_by_id)
{
    Uint256HashSet ids;
    for (const auto& [id, msg_hash] : msg_hash_by_id) {
        if (uint256 voted; GetVoteForId(llmqType, id, voted) && voted == msg_hash) ids.insert(id);
    }
    if (ids.empty()) return;
    // Through the time keys, which CleanupOldVotes would otherwise follow to a later vote
    std::unique_ptr<CDBIterator> pcursor(db->NewIterator());
    auto start = std::make_tuple(std::string("rs_vt"), static_cast<uint32_t>(0), static_cast<Consensus::LLMQType>(0), uint256());
    pcursor->Seek(start);

    CDBBatch batch(*db);
    while (pcursor->Valid()) {
        decltype(start) k;
        if (!pcursor->GetKey(k) || std::get<0>(k) != "rs_vt") {
            break;
        }
        if (std::get<2>(k) == llmqType && ids.count(std::get<3>(k))) {
            batch.Erase(k);
            batch.Erase(std::make_tuple(std::string("rs_v"), llmqType, std::get<3>(k)));
        }
        pcursor->Next();
    }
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
    db{db_params},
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

bool CSigningManager::IsBls24Active() const
{
    return GetBls24State(m_chainman, WITH_LOCK(::cs_main, return m_chainman.ActiveTip())).enabled;
}

uint256 CSigningManager::Bls24MasternodeOf(const uint256& verified_pro_tx_hash) const
{
    if (verified_pro_tx_hash.IsNull() ||
        m_chainman.ActiveEvo().dmnman->GetListAtChainTip().GetValidMN(verified_pro_tx_hash) == nullptr) {
        // A masternode that is banned is no such peer: its key costs nothing to keep
        return {};
    }
    LOCK(cs_pending);
    const auto it{m_discredited_until.find(verified_pro_tx_hash)};
    if (it != m_discredited_until.end() && GetTime<std::chrono::seconds>().count() < it->second) return {};
    return verified_pro_tx_hash;
}

void CSigningManager::DiscreditSourceOf(NodeId node_id)
{
    LOCK(cs_pending);
    const auto it{m_masternode_of.find(node_id)};
    if (it == m_masternode_of.end()) return;
    const int64_t now{GetTime<std::chrono::seconds>().count()};
    std::erase_if(m_discredited_until, [&](const auto& entry) { return entry.second <= now; });
    m_discredited_until[it->second] = now + BLS24_DISCREDIT_SECONDS;
}

void CSigningManager::VerifyAndProcessRecoveredSig(NodeId from, std::shared_ptr<CRecoveredSig> recoveredSig,
                                                   bool limited, const uint256& masternode)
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
    if (limited) m_paced_nodes.insert(from);
    if (!masternode.IsNull()) m_masternode_of[from] = masternode;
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
    m_paced_nodes.erase(node_id);
    m_masternode_of.erase(node_id);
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

        // TODO: refactor it to remove duplicated code with `CSigSharesManager::CollectPendingSigSharesToVerify`
        std::unordered_set<std::pair<NodeId, uint256>, StaticSaltedHasher> uniqueSignHashes;
        size_t erasedCount{0};
        std::unordered_map<NodeId, size_t> taken_of_paced;
        // Read here, where the lock is held: the callbacks below are not seen to hold it
        const auto paced_nodes{m_paced_nodes};
        IterateNodesRandom(pendingRecoveredSigs, [&]() {
            return uniqueSignHashes.size() < maxUniqueSessions;
        }, [&](NodeId nodeId, std::list<std::shared_ptr<const CRecoveredSig>>& ns) {
            if (ns.empty()) {
                return false;
            }
            auto& recSig = *ns.begin();
            // The pace is of the recovered signatures on BLS24-509: one of BLS12-381 is taken as it always was
            const bool paced{paced_nodes.count(nodeId) != 0 && Consensus::IsBls24LLMQ(recSig->getLlmqType())};
            if (paced && taken_of_paced[nodeId] >= MAX_BLS24_RECSIGS_OF_OUTSIDER_IN_BATCH) {
                // The others of this peer with the batches that follow
                return false;
            }

            bool alreadyHave = db.HasRecoveredSigForHash(recSig->GetHash());
            if (!alreadyHave) {
                uniqueSignHashes.emplace(nodeId, recSig->buildSignHash().Get());
                retSigShares[nodeId].emplace_back(recSig);
                if (paced) ++taken_of_paced[nodeId];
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
        std::erase_if(m_paced_nodes, [&](NodeId node_id) EXCLUSIVE_LOCKS_REQUIRED(cs_pending) {
            return pendingRecoveredSigs.count(node_id) == 0;
        });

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
    auto llmqType = recoveredSig->getLlmqType();

    if (db.HasRecoveredSigForHash(recoveredSig->GetHash())) {
        return false;
    }

    auto signHash = recoveredSig->buildSignHash();

    LogPrint(BCLog::LLMQ, "CSigningManager::%s -- valid recSig. signHash=%s, id=%s, msgHash=%s\n", __func__,
            signHash.ToString(), recoveredSig->getId().ToString(), recoveredSig->getMsgHash().ToString());

    if (Params().GetConsensus().IsPlatformType(llmqType)) {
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

void CSigningManager::ForgetSigning(Consensus::LLMQType llmqType, const Uint256HashMap<uint256>& msg_hash_by_id)
{
    for (const auto& [id, msg_hash] : msg_hash_by_id) {
        if (db.HasRecoveredSig(llmqType, id, msg_hash)) db.TruncateRecoveredSig(llmqType, id);
    }
    db.EraseVotesFor(llmqType, msg_hash_by_id);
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

bool CSigningManager::GetRecoveredSigById(Consensus::LLMQType llmqType, const uint256& id, CRecoveredSig& ret) const
{
    return db.GetRecoveredSigById(llmqType, id, ret);
}

bool CSigningManager::HasRecoveredSigForSession(const uint256& signHash) const
{
    return db.HasRecoveredSigForSession(signHash);
}

bool CSigningManager::HasRecoveredSigForSigning(Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash) const
{
    return Params().GetConsensus().IsPlatformType(llmqType) ? db.HasRecoveredSig(llmqType, id, msgHash)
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
    if (Params().GetConsensus().IsPlatformType(llmqType)) return false;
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
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    if (!llmq_params_opt.has_value()) {
        return false;
    }
    auto quorums = qman.ScanQuorums(llmqType, llmq_params_opt->keepOldConnections);
    return std::ranges::any_of(quorums, [&quorumHash](const auto& q) { return q->qc->quorumHash == quorumHash; });
}

} // namespace llmq
