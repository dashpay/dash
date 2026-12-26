// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_GOVERNANCE_GOVERNANCE_H
#define BITCOIN_GOVERNANCE_GOVERNANCE_H

#include <cachemap.h>
#include <cachemultimap.h>
#include <governance/vote.h>
#include <kernel/cs_main.h> // IWYU pragma: export
#include <primitives/transaction.h>
#include <saltedhasher.h>
#include <serialize.h>
#include <sync.h>
#include <uint256.h>
#include <unordered_lru_cache.h>
#include <util/fs.h>
#include <util/time.h>

#include <atomic>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <stddef.h>
#include <stdint.h>
#include <string>
#include <utility>
#include <vector>

class CBloomFilter;
class CBlockIndex;
class DataStream;
class CDeterministicMNList;
class CDeterministicMNManager;
class ChainstateManager;
template<typename T>
class CFlatDB;
class CGovernanceException;
class CGovernanceObject;
class CInv;
class CMasternodeMetaMan;
class CMasternodeSync;
class CService;
struct RPCResult;
class UniValue;

namespace governance {
class CollateralSource;
class SuperblockManager;

struct OrphanVote {
    CGovernanceVote vote;
    NodeSeconds expiration;

    OrphanVote() = default;
    OrphanVote(const CGovernanceVote& vote, NodeSeconds expiration) : vote(vote), expiration(expiration) {}

    SERIALIZE_METHODS(OrphanVote, obj)
    {
        // Preserve the historical integer Unix-seconds representation on disk.
        READWRITE(obj.vote, Using<ChronoFormatter<int64_t>>(obj.expiration));
    }
};

//! Orders by masternode, signal, outcome and signing key but not by time, so that a parent keeps one orphan vote
//! for each of them, see InsertOrphanVote()
bool operator<(const OrphanVote& lhs, const OrphanVote& rhs);
} // namespace governance

static constexpr int RATE_BUFFER_SIZE = 5;
static constexpr bool DEFAULT_GOVERNANCE_ENABLE{true};

class CRateCheckBuffer
{
private:
    std::vector<int64_t> vecTimestamps;

    int nDataStart{0};
    int nDataEnd{0};
    bool fBufferEmpty{true};

public:
    CRateCheckBuffer() :
        vecTimestamps(RATE_BUFFER_SIZE)
    {
    }

    void AddTimestamp(int64_t nTimestamp)
    {
        if ((nDataEnd == nDataStart) && !fBufferEmpty) {
            // Buffer full, discard 1st element
            nDataStart = (nDataStart + 1) % RATE_BUFFER_SIZE;
        }
        vecTimestamps[nDataEnd] = nTimestamp;
        nDataEnd = (nDataEnd + 1) % RATE_BUFFER_SIZE;
        fBufferEmpty = false;
    }

    int64_t GetMinTimestamp() const
    {
        int nIndex = nDataStart;
        int64_t nMin = std::numeric_limits<int64_t>::max();
        if (fBufferEmpty) {
            return nMin;
        }
        do {
            if (vecTimestamps[nIndex] < nMin) {
                nMin = vecTimestamps[nIndex];
            }
            nIndex = (nIndex + 1) % RATE_BUFFER_SIZE;
        } while (nIndex != nDataEnd);
        return nMin;
    }

    int64_t GetMaxTimestamp() const
    {
        int nIndex = nDataStart;
        int64_t nMax = 0;
        if (fBufferEmpty) {
            return nMax;
        }
        do {
            if (vecTimestamps[nIndex] > nMax) {
                nMax = vecTimestamps[nIndex];
            }
            nIndex = (nIndex + 1) % RATE_BUFFER_SIZE;
        } while (nIndex != nDataEnd);
        return nMax;
    }

    int GetCount() const
    {
        if (fBufferEmpty) {
            return 0;
        }
        if (nDataEnd > nDataStart) {
            return nDataEnd - nDataStart;
        }
        return RATE_BUFFER_SIZE - nDataStart + nDataEnd;
    }

    double GetRate() const
    {
        int nCount = GetCount();
        if (nCount < RATE_BUFFER_SIZE) {
            return 0.0;
        }
        int64_t nMin = GetMinTimestamp();
        int64_t nMax = GetMaxTimestamp();
        if (nMin == nMax) {
            // multiple objects with the same timestamp => infinite rate
            return 1.0e10;
        }
        return static_cast<double>(nCount) / static_cast<double>(nMax - nMin);
    }

    SERIALIZE_METHODS(CRateCheckBuffer, obj)
    {
        READWRITE(obj.vecTimestamps, obj.nDataStart, obj.nDataEnd, obj.fBufferEmpty);
    }
};

class GovernanceStore
{
protected:
    struct last_object_rec {
        explicit last_object_rec(bool fStatusOKIn = true) :
            triggerBuffer(),
            fStatusOK(fStatusOKIn)
        {
        }

        SERIALIZE_METHODS(last_object_rec, obj)
        {
            READWRITE(obj.triggerBuffer, obj.fStatusOK);
        }

        CRateCheckBuffer triggerBuffer;
        bool fStatusOK;
    };

    using txout_m_t = std::map<COutPoint, last_object_rec>;
    using vote_cmm_t = CacheMultiMap<uint256, governance::OrphanVote>;

protected:
    static constexpr int MAX_CACHE_SIZE = 1000000;
    //! One masternode key can sign votes for any number of parents that do not exist, so the orphan
    //! vote cache is kept small: about 40 MB when full, at roughly 800 bytes an entry.
    //! Such a flood evicts the votes of other masternodes, but in practice it does not keep out a trigger they
    //! fund: each of their votes makes us request the trigger again, and at 2000 flood votes per second a vote
    //! stays for about 25 seconds. Per-masternode limits are not worth their complexity.
    static constexpr uint32_t MAX_ORPHAN_VOTES{50'000};
    static const std::string SERIALIZATION_VERSION_STRING;

protected:
    // critical section to protect the inner data structures
    mutable Mutex cs_store;

    // keep track of the scanning errors
    std::map<uint256, std::shared_ptr<CGovernanceObject>> mapObjects GUARDED_BY(cs_store);
    // mapErasedGovernanceObjects contains key-value pairs, where
    //   key   - governance object's hash
    //   value - expiration time for deleted objects
    std::map<uint256, int64_t> mapErasedGovernanceObjects GUARDED_BY(cs_store);
    vote_cmm_t cmmapOrphanVotes GUARDED_BY(cs_store);
    //! Orphan votes with lattice signatures, which are many times larger: bounded apart from
    //! the others, and not written to disk
    vote_cmm_t cmmapOrphanVotesLattice GUARDED_BY(cs_store);
    txout_m_t mapLastMasternodeObject GUARDED_BY(cs_store);
    // used to check for changed voting keys
    std::shared_ptr<CDeterministicMNList> lastMNListForVotingKeys GUARDED_BY(cs_store);

public:
    GovernanceStore();
    ~GovernanceStore() = default;

    template<typename Stream_>
    void Serialize(Stream_& s_) const EXCLUSIVE_LOCKS_REQUIRED(!cs_store)
    {
        ParamsStream s{s_, GOVERNANCE_DISK};
        LOCK(cs_store);
        s   << SERIALIZATION_VERSION_STRING
            << mapErasedGovernanceObjects
            << cmmapOrphanVotes
            << mapObjects
            << mapLastMasternodeObject
            << *lastMNListForVotingKeys;
    }

    template<typename Stream_>
    void Unserialize(Stream_& s_) EXCLUSIVE_LOCKS_REQUIRED(!cs_store)
    {
        ParamsStream s{s_, GOVERNANCE_DISK};
        Clear();

        LOCK(cs_store);
        std::string strVersion;
        s >> strVersion;
        if (strVersion != SERIALIZATION_VERSION_STRING) {
            return;
        }

        s   >> mapErasedGovernanceObjects
            >> cmmapOrphanVotes
            >> mapObjects
            >> mapLastMasternodeObject
            >> *lastMNListForVotingKeys;
        // The cache stores its capacity, which is 1'000'000 in a file written by an earlier version
        cmmapOrphanVotes.SetMaxSize(MAX_ORPHAN_VOTES);
    }

    void Clear()
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);

    std::string ToString() const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
};

//
// Governance Manager : Contains all proposals for the budget
//
class CGovernanceManager : public GovernanceStore
{
private:
    using db_type = CFlatDB<GovernanceStore>;
    using object_ref_cm_t = CacheMap<uint256, std::shared_ptr<CGovernanceObject>>;

private:
    const std::unique_ptr<db_type> m_db;
    bool is_loaded{false};

    CMasternodeMetaMan& m_mn_metaman;
    const ChainstateManager& m_chainman;
    governance::SuperblockManager& m_superblocks;
    CMasternodeSync& m_mn_sync;
    //! Null on a node that can't look up proposal collateral
    const governance::CollateralSource* const m_collateral;

    int64_t nTimeLastDiff{0};
    // keep track of current block height
    std::atomic<int> nCachedBlockHeight{0};
    //! Whether masternodes can have lattice keys in the block after the tip
    std::atomic<bool> m_lattice_signatures{false};
    object_ref_cm_t cmapVoteToObject;
    std::map<uint256, std::shared_ptr<CGovernanceObject>> mapPostponedObjects;
    std::set<uint256> setAdditionalRelayObjects;
    //! Triggers refused for their size. Versions without the limit relay them, so remember each one: we then fetch it
    //! from, and discourage, a single peer.
    Uint256LruHashMap<bool, 1000> m_oversized_triggers GUARDED_BY(cs_store);
    bool fRateChecksEnabled{true};

    mutable Mutex cs_relay;
    std::vector<CInv> m_relay_invs GUARDED_BY(cs_relay);

public:
    CGovernanceManager() = delete;
    CGovernanceManager(const CGovernanceManager&) = delete;
    CGovernanceManager& operator=(const CGovernanceManager&) = delete;
    explicit CGovernanceManager(const fs::path& data_dir, CMasternodeMetaMan& mn_metaman, const ChainstateManager& chainman,
                                governance::SuperblockManager& superblocks,
                                CMasternodeSync& mn_sync, const governance::CollateralSource* collateral);
    ~CGovernanceManager();

    // Basic initialization and querying
    bool IsValid() const { return is_loaded; }
    const governance::CollateralSource* GetCollateralSource() const { return m_collateral; }
    //! Whether proposal collateral can't be checked yet because the collateral source is still catching up
    bool IsCollateralSourceBehind() const;
    bool LoadCache(bool load_cache)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    [[nodiscard]] static RPCResult GetJsonHelp(const std::string& key, bool optional);
    std::string ToString() const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    [[nodiscard]] UniValue ToJson() const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    void Clear()
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);

    // Getters/Setters
    int GetCachedBlockHeight() const { return nCachedBlockHeight; }
    /** Whether votes and objects with the signatures of lattice keys are taken from the network:
     *  once pqai is active. Before that they are dropped without a score. */
    bool AcceptsLatticeSignatures() const { return m_lattice_signatures; }
    int64_t GetLastDiffTime() const { return nTimeLastDiff; }
    std::vector<CGovernanceVote> GetCurrentVotes(const uint256& nParentHash, const COutPoint& mnCollateralOutpointFilter) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    void GetAllNewerThan(std::vector<CGovernanceObject>& objs, int64_t nMoreThanTime,
                         bool include_postponed = false) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    void UpdateLastDiffTime(int64_t nTimeIn) { nTimeLastDiff = nTimeIn; }

    // Networking
    /**
     * This is called by AlreadyHave in net_processing.cpp as part of the inventory
     * retrieval process.  Returns true if we want to retrieve the object, otherwise
     * false. (Note logic is inverted in AlreadyHave).
     */
    bool ConfirmInventoryRequest(const CInv& inv)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    bool ProcessVoteAndRelay(const CGovernanceVote& vote, CGovernanceException& exception)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store, !cs_relay);
    void RelayObject(const CGovernanceObject& obj)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_relay);
    void RelayVote(const CGovernanceVote& vote)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_relay);

    // Notification interface trigger
    void UpdatedBlockTip(const CBlockIndex* pindex)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store, !cs_relay);
    //! Whether lattice signatures are accepted follows every change of the tip, also one that only
    //! disconnects blocks and one during the initial download
    void UpdateLatticeSignatures(const CBlockIndex* pindex);

    // Signer interface
    bool MasternodeRateCheck(const CGovernanceObject& govobj, bool fUpdateFailStatus = false)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    std::shared_ptr<CGovernanceObject> FindGovernanceObjectByDataHash(const uint256& nDataHash)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    std::vector<std::shared_ptr<const CGovernanceObject>> GetApprovedProposals(const CDeterministicMNList& tip_mn_list)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    void AddGovernanceObject(CGovernanceObject& govobj, const std::string& peer_str)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store, !cs_relay);
    /** Test-only helper: inserts an object into the syncable object store without
     *  running collateral or chain validation. */
    void AddGovernanceObjectForTesting(const CGovernanceObject& govobj)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);

    // Thread-safe accessors
    bool HaveObjectForHash(const uint256& nHash) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    bool HaveObjectForFetch(const uint256& nHash) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    bool HaveSyncableObjectForHash(const uint256& nHash) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    bool HaveVoteForHash(const uint256& nHash) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    bool SerializeObjectForHash(const uint256& nHash, DataStream& ss) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    bool SerializeVoteForHash(const uint256& nHash, DataStream& ss) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    std::shared_ptr<CGovernanceObject> FindGovernanceObject(const uint256& nHash) EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    int GetVoteCount() const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    void AddPostponedObject(const CGovernanceObject& govobj)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);

    std::shared_ptr<const CGovernanceObject> FindConstGovernanceObject(const uint256& nHash) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);

    // Used by NetGovernance
    std::vector<CInv> FetchRelayInventory() EXCLUSIVE_LOCKS_REQUIRED(!cs_relay);
    void CheckAndRemove() EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    std::pair<std::vector<uint256>, std::vector<uint256>> FetchGovernanceObjectVotes(
        size_t peers_per_hash_max, int64_t now, std::map<uint256, std::map<CService, int64_t>>& map_asked_recently) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    /** Build bloom filter of existing votes for a governance object (for sync requests) */
    [[nodiscard]] CBloomFilter GetVoteBloomFilter(const uint256& nHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    /** Returns inventory items for all syncable (non-deleted, non-expired) governance objects */
    [[nodiscard]] std::vector<CInv> GetSyncableObjectInvs() const EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    /** Returns inventory items for syncable votes on a specific object, filtered by bloom filter */
    [[nodiscard]] std::vector<CInv> GetSyncableVoteInvs(const uint256& nProp, const CBloomFilter& filter) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);
    bool ProcessObject(const std::string& peer_str, const uint256& hash, CGovernanceObject& govobj)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !cs_store, !cs_relay);

    CDeterministicMNManager& GetMNManager();
    /** Process a governance vote. Returns true on success.
     *  If the vote is for an unknown object (orphan), hashToRequest is set to the object hash. */
    bool ProcessVote(const CGovernanceVote& vote, CGovernanceException& exception, uint256& hashToRequest)
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);


private:
    // Internal counterparts to "Thread-safe accessors"
    void AddPostponedObjectInternal(const CGovernanceObject& govobj)
        EXCLUSIVE_LOCKS_REQUIRED(cs_store);
    std::shared_ptr<CGovernanceObject> FindGovernanceObjectInternal(const uint256& nHash)
        EXCLUSIVE_LOCKS_REQUIRED(cs_store);

    std::shared_ptr<const CGovernanceObject> FindConstGovernanceObjectInternal(const uint256& nHash) const
        EXCLUSIVE_LOCKS_REQUIRED(cs_store);

    // Internal counterpart to "Signer interface"
    void AddGovernanceObjectInternal(CGovernanceObject& govobj, const std::string& peer_str)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, cs_store, !cs_relay);

    // ...
    void MasternodeRateUpdate(const CGovernanceObject& govobj)
        EXCLUSIVE_LOCKS_REQUIRED(cs_store);

    /** Queue a deferred re-announcement for a trigger that is too new to propagate
     *  reliably yet. Only call this for triggers we are keeping. */
    void ScheduleTriggerRelay(const CGovernanceObject& govobj)
        EXCLUSIVE_LOCKS_REQUIRED(cs_store);

    bool MasternodeRateCheck(const CGovernanceObject& govobj, bool fUpdateFailStatus, bool fForce, bool& fRateCheckBypassed)
        EXCLUSIVE_LOCKS_REQUIRED(cs_store);

    void CheckPostponedObjects()
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, cs_store, !cs_relay);

    void InitOnLoad()
        EXCLUSIVE_LOCKS_REQUIRED(!cs_store);

    void CheckOrphanVotes(const std::shared_ptr<CGovernanceObject>& govobj)
        EXCLUSIVE_LOCKS_REQUIRED(cs_store, !cs_relay);

    /** Whether cached YES-FUNDING votes for the unknown object nHash, counted once per masternode
     *  with its voting weight, reach the threshold a proposal needs to be funded. */
    bool OrphanVotesReachFundingThreshold(const uint256& nHash, const CDeterministicMNList& tip_mn_list)
        EXCLUSIVE_LOCKS_REQUIRED(cs_store);

    void RebuildIndexes()
        EXCLUSIVE_LOCKS_REQUIRED(cs_store);

    void RemoveInvalidVotes()
        EXCLUSIVE_LOCKS_REQUIRED(cs_store);
};

#endif // BITCOIN_GOVERNANCE_GOVERNANCE_H
