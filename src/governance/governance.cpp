// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <governance/governance.h>

#include <evo/deterministicmns.h>
#include <evo/evochainstate.h>
#include <evo/snapshot_types.h>
#include <flat-database.h>
#include <governance/common.h>
#include <governance/object.h>
#include <governance/superblock.h>
#include <masternode/meta.h>
#include <masternode/sync.h>
#include <pqmn/deployment.h>
#include <pqmn/keys.h>

#include <arith_uint256.h>
#include <bls/bls.h>
#include <cachemap.h>
#include <cachemultimap.h>
#include <chain.h>
#include <chainparams.h>
#include <common/bloom.h>
#include <consensus/params.h>
#include <deploymentstatus.h>
#include <evo/dmn_types.h>
#include <evo/dmnstate.h>
#include <evo/types.h>
#include <governance/collateral.h>
#include <governance/vote.h>
#include <governance/votedb.h>
#include <logging.h>
#include <netaddress.h>
#include <node/interface_ui.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <pubkey.h>
#include <random.h>
#include <saltedhasher.h>
#include <serialize.h>
#include <span.h>
#include <streams.h>
#include <sync.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/check.h>
#include <util/std23.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

#include <gsl/pointers.h>
#include <univalue.h>

#include <algorithm>
#include <compare>
#include <functional>
#include <initializer_list>
#include <limits>
#include <list>
#include <optional>
#include <ratio>
#include <set>
#include <tuple>
#include <unordered_map>
#include <utility>

namespace fs {
class path;
} // namespace fs

const std::string GovernanceStore::SERIALIZATION_VERSION_STRING = "CGovernanceManager-Version-17";

namespace {
constexpr std::chrono::seconds GOVERNANCE_DELETION_DELAY{10min};
constexpr std::chrono::seconds GOVERNANCE_ORPHAN_EXPIRATION_TIME{10min};
// A vote stays valid for as long as its masternode's key does, so anyone can replay old votes for objects
// we no longer have. A vote only runs ahead of its parent while both are being relayed, so only a recently
// signed one is held as an orphan.
constexpr std::chrono::seconds MAX_ORPHAN_VOTE_AGE{1h};
constexpr std::chrono::seconds MAX_TIME_FUTURE_DEVIATION{1h};
// Margin below MAX_TIME_FUTURE_DEVIATION so lagging-clock peers don't reject near-limit objects.
constexpr std::chrono::seconds RELIABLE_PROPAGATION_TIME{60};

// The encoding chooses which key to verify: IsValidForUnknownParent accepts only compact
// signatures by the voting key and BLS signatures by the operator key.
bool UsesVotingKey(const CGovernanceVote& vote)
{
    return vote.GetSignal() == VOTE_SIGNAL_FUNDING && (vote.GetSignatureSize() == CGovernanceVote::COMPACT_SIG_SIZE ||
                                                       vote.GetSignatureSize() == CGovernanceVote::LATTICE_VOTING_SIG_SIZE);
}

// A vote with lattice signatures is up to 35 times the size of one without, and the cache of
// orphan votes is bounded by a number of entries that was chosen for the small ones. The
// large ones have a cache of their own, so that no number of small votes takes their room:
// 56 MB of their signatures at most, since the cache holds each vote twice (in its list and
// as a key of its index). An orphan vote is signed by its masternode (it is verified
// before it is kept), and each masternode has a share of that cache which it cannot exceed,
// so that one masternode, or a few, cannot fill it and have the votes of the others dropped.
// The share is half the voting key's and half the operator key's: the two are held by
// different people, and neither has the votes of the other refused by filling it.
constexpr size_t MAX_ORPHAN_VOTES_FOR_LATTICE_SIG{8192};
constexpr size_t MAX_LATTICE_ORPHAN_VOTES_PER_MASTERNODE_KEY{32};

bool IsLatticeSigned(const CGovernanceVote& vote) { return vote.GetSignatureSize() > CGovernanceVote::BLS_SIG_SIZE; }

void InsertOrphanVote(CacheMultiMap<uint256, governance::OrphanVote>& cache, const CDeterministicMNList& tip_mn_list,
                      const governance::OrphanVote& orphan_vote, CDeterministicMNManager* pq_keys)
{
    const auto& parent = orphan_vote.vote.GetParentHash();
    if (const auto cached{cache.Find(parent, orphan_vote)}) {
        // Only an unexpired vote that still verifies against the current key may suppress a new one
        const bool usable{cached->expiration >= Now<NodeSeconds>() &&
                          cached->vote.IsValid(tip_mn_list, UsesVotingKey(cached->vote), pq_keys)};
        if (usable && cached->vote.GetTimestamp() >= orphan_vote.vote.GetTimestamp()) return;
        // (it takes the place of the vote it supersedes, in the same share)
        cache.Erase(parent, *cached);
    } else if (IsLatticeSigned(orphan_vote.vote)) {
        // A share that is full keeps its newest votes: whoever sends a key's old votes again
        // (anyone can, they are signed) takes no room from a vote the key signs now. A vote
        // that is in the cache already was answered above and moves nothing here.
        const bool by_voting_key{UsesVotingKey(orphan_vote.vote)};
        size_t of_key{0};
        const auto& items{cache.GetItemList()};
        auto oldest{items.end()};
        for (auto it{items.begin()}; it != items.end(); ++it) {
            if (it->value.vote.GetMasternodeOutpoint() == orphan_vote.vote.GetMasternodeOutpoint() &&
                UsesVotingKey(it->value.vote) == by_voting_key) {
                ++of_key;
                if (oldest == items.end() || it->value.vote.GetTimestamp() < oldest->value.vote.GetTimestamp()) oldest = it;
            }
        }
        if (of_key >= MAX_LATTICE_ORPHAN_VOTES_PER_MASTERNODE_KEY) {
            if (orphan_vote.vote.GetTimestamp() <= oldest->value.vote.GetTimestamp()) return;
            const uint256 oldest_parent{oldest->key};
            const governance::OrphanVote oldest_vote{oldest->value};
            cache.Erase(oldest_parent, oldest_vote);
        }
    }
    cache.Insert(parent, orphan_vote);
}

//! A trigger must be dated within the last two superblock cycles and not too far in the future.
bool IsTriggerTimeInRange(const CGovernanceObject& govobj)
{
    const COutPoint& masternodeOutpoint = govobj.GetMasternodeOutpoint();
    const auto timestamp{govobj.CreationTime()};
    const auto now{std::chrono::time_point_cast<std::chrono::seconds>(NodeClock::now())};
    const auto superblock_cycle{Params().GetConsensus().nSuperblockCycle * Params().GetConsensus().PowTargetSpacing()};

    std::string strHash = govobj.GetHash().ToString();

    if (timestamp < now - 2 * superblock_cycle) {
        LogPrint(BCLog::GOBJECT, /* Continued */
                 "CGovernanceManager::MasternodeRateCheck -- object %s rejected due to too old timestamp, masternode = "
                 "%s, timestamp = %d, current time = %d\n",
                 strHash, masternodeOutpoint.ToStringShort(), govobj.GetCreationTime(),
                 TicksSinceEpoch<std::chrono::seconds>(now));
        return false;
    }

    if (timestamp > now + MAX_TIME_FUTURE_DEVIATION) {
        LogPrint(BCLog::GOBJECT, /* Continued */
                 "CGovernanceManager::MasternodeRateCheck -- object %s rejected due to too new (future) timestamp, "
                 "masternode = %s, timestamp = %d, current time = %d\n",
                 strHash, masternodeOutpoint.ToStringShort(), govobj.GetCreationTime(),
                 TicksSinceEpoch<std::chrono::seconds>(now));
        return false;
    }

    return true;
}

bool IsSyncableObject(const std::shared_ptr<CGovernanceObject>& govobj)
{
    const auto& obj = *Assert(govobj);
    return !obj.IsSetCachedDelete() && !obj.IsSetExpired();
}

class ScopedLockBool
{
    bool& ref;
    bool fPrevValue;

public:
    ScopedLockBool(Mutex& _cs, bool& _ref, bool _value) :
        ref(_ref)
    {
        AssertLockHeld(_cs);
        fPrevValue = ref;
        ref = _value;
    }

    ~ScopedLockBool() { ref = fPrevValue; }
};
} // anonymous namespace

bool governance::operator<(const OrphanVote& lhs, const OrphanVote& rhs)
{
    const auto slot = [](const CGovernanceVote& vote) {
        return std::tuple{vote.GetMasternodeOutpoint(), vote.GetSignal(), vote.GetOutcome(), UsesVotingKey(vote)};
    };
    return slot(lhs.vote) < slot(rhs.vote);
}

GovernanceStore::GovernanceStore() :
    cs_store(),
    mapObjects(),
    mapErasedGovernanceObjects(),
    cmmapOrphanVotes(MAX_ORPHAN_VOTES),
    cmmapOrphanVotesLattice(MAX_ORPHAN_VOTES_FOR_LATTICE_SIG),
    mapLastMasternodeObject(),
    lastMNListForVotingKeys(std::make_shared<CDeterministicMNList>())
{
}

CGovernanceManager::CGovernanceManager(const fs::path& data_dir, CMasternodeMetaMan& mn_metaman,
                                       const ChainstateManager& chainman, governance::SuperblockManager& superblocks,
                                       CMasternodeSync& mn_sync, const governance::CollateralSource* collateral) :
    m_db{std::make_unique<db_type>(data_dir, "governance.dat", "magicGovernanceCache", chainman.GetParams().MessageStart())},
    m_mn_metaman{mn_metaman},
    m_chainman{chainman},
    m_superblocks{superblocks},
    m_mn_sync{mn_sync},
    m_collateral{collateral},
    cmapVoteToObject{MAX_CACHE_SIZE},
    mapPostponedObjects{}
{
}

bool CGovernanceManager::IsCollateralSourceBehind() const
{
    return m_collateral && !m_collateral->IsCollateralSynced();
}

CGovernanceManager::~CGovernanceManager()
{
    // Reset the paired SuperblockManager so its loaded-flag and trigger map don't
    // outlive us. node.sbman (its owner) must outlive govman -- see PrepareShutdown
    // in init.cpp and the test teardown ordering.
    m_superblocks.Clear();
    if (!is_loaded) return;
    m_db->Store(*this);
}

bool CGovernanceManager::LoadCache(bool load_cache)
{
    AssertLockNotHeld(cs_store);
    assert(m_db != nullptr);
    is_loaded = load_cache ? m_db->Load(*this) : m_db->Store(*this);
    if (is_loaded && load_cache) {
        nCachedBlockHeight = WITH_LOCK(::cs_main, return m_chainman.ActiveChain().Height());
        CheckAndRemove();
        InitOnLoad();
    }
    m_superblocks.SetLoaded(is_loaded);
    return is_loaded;
}

void CGovernanceManager::RelayObject(const CGovernanceObject& obj)
{
    AssertLockNotHeld(cs_relay);
    if (!m_mn_sync.IsSynced()) {
        LogPrint(BCLog::GOBJECT, "%s -- won't relay until fully synced\n", __func__);
        return;
    }

    LOCK(cs_relay);
    m_relay_invs.emplace_back(MSG_GOVERNANCE_OBJECT, obj.GetHash());
}

void CGovernanceManager::RelayVote(const CGovernanceVote& vote)
{
    AssertLockNotHeld(cs_relay);
    if (!m_mn_sync.IsSynced()) {
        LogPrint(BCLog::GOBJECT, "%s -- won't relay until fully synced\n", __func__);
        return;
    }

    const auto tip_mn_list = m_chainman.ActiveEvo().dmnman->GetListAtChainTip();
    auto dmn = tip_mn_list.GetMNByCollateral(vote.GetMasternodeOutpoint());
    if (!dmn) {
        return;
    }

    LOCK(cs_relay);
    m_relay_invs.emplace_back(MSG_GOVERNANCE_OBJECT_VOTE, vote.GetHash());
}

// Accessors for thread-safe access to maps
bool CGovernanceManager::HaveObjectForHash(const uint256& nHash) const
{
    LOCK(cs_store);
    return (mapObjects.count(nHash) == 1 || mapPostponedObjects.count(nHash) == 1);
}

bool CGovernanceManager::HaveObjectForFetch(const uint256& nHash) const
{
    LOCK(cs_store);

    if (mapErasedGovernanceObjects.count(nHash) != 0) {
        return false;
    }

    auto it = mapObjects.find(nHash);
    if (it != mapObjects.end()) {
        return IsSyncableObject(it->second);
    }

    it = mapPostponedObjects.find(nHash);
    if (it != mapPostponedObjects.end()) {
        return IsSyncableObject(it->second);
    }

    return false;
}

bool CGovernanceManager::HaveSyncableObjectForHash(const uint256& nHash) const
{
    LOCK(cs_store);
    const auto it = mapObjects.find(nHash);
    if (it == mapObjects.end()) {
        return false;
    }

    return IsSyncableObject(it->second);
}

bool CGovernanceManager::SerializeObjectForHash(const uint256& nHash, DataStream& ss) const
{
    LOCK(cs_store);
    auto it = mapObjects.find(nHash);
    if (it == mapObjects.end()) {
        it = mapPostponedObjects.find(nHash);
        if (it == mapPostponedObjects.end())
            return false;
    }
    ss << GOVERNANCE_NETWORK(it->second);
    return true;
}

bool CGovernanceManager::HaveVoteForHash(const uint256& nHash) const
{
    LOCK(cs_store);

    std::shared_ptr<CGovernanceObject> pGovobj{nullptr};
    return cmapVoteToObject.Get(nHash, pGovobj) && WITH_LOCK(pGovobj->cs, return pGovobj->GetVoteFile().HasVote(nHash));
}

int CGovernanceManager::GetVoteCount() const
{
    LOCK(cs_store);
    return static_cast<int>(cmapVoteToObject.GetSize());
}

bool CGovernanceManager::SerializeVoteForHash(const uint256& nHash, DataStream& ss) const
{
    LOCK(cs_store);

    std::shared_ptr<CGovernanceObject> pGovobj{nullptr};
    return cmapVoteToObject.Get(nHash, pGovobj) && WITH_LOCK(pGovobj->cs, return pGovobj->GetVoteFile().SerializeVoteToStream(nHash, ss));
}

void CGovernanceManager::AddPostponedObject(const CGovernanceObject& govobj)
{
    LOCK(cs_store);
    AddPostponedObjectInternal(govobj);
}

void CGovernanceManager::AddPostponedObjectInternal(const CGovernanceObject& govobj)
{
    AssertLockHeld(cs_store);
    mapPostponedObjects.emplace(govobj.GetHash(), std::make_shared<CGovernanceObject>(govobj));
}

bool CGovernanceManager::ProcessObject(const std::string& peer_str, const uint256& nHash, CGovernanceObject& govobj)
{
    std::string strHash = nHash.ToString();

    LOCK(cs_store);

    if (mapObjects.count(nHash) || mapPostponedObjects.count(nHash) || mapErasedGovernanceObjects.count(nHash)) {
        LogPrint(BCLog::GOBJECT, "MNGOVERNANCEOBJECT -- Received already seen object: %s\n", strHash);
        return true;
    }

    // Settle whether a trigger can be kept before its signature is checked or it is stored. A trigger
    // that is not live at our tip can come from an honest peer, one whose tip is a few blocks away or
    // that runs a version which keeps triggers for any height; data that cannot be read cannot.
    if (govobj.GetObjectType() == GovernanceObject::TRIGGER) {
        if (const size_t data_size{govobj.Object().vchData.size()}; data_size > governance::MAX_TRIGGER_DATA_SIZE) {
            LogPrint(BCLog::GOBJECT, "MNGOVERNANCEOBJECT -- trigger data is too large (%d bytes) - %s\n", data_size,
                     strHash);
            m_oversized_triggers.insert(nHash, true);
            return false;
        }
        switch (governance::CheckTrigger(govobj, nCachedBlockHeight)) {
        case governance::TriggerStatus::Live:
            break;
        case governance::TriggerStatus::Malformed:
            LogPrint(BCLog::GOBJECT, "MNGOVERNANCEOBJECT -- trigger data is not a superblock - %s\n", strHash);
            return false;
        case governance::TriggerStatus::NotLive:
            LogPrint(BCLog::GOBJECT, "MNGOVERNANCEOBJECT -- trigger is not live at height %d - %s\n",
                     nCachedBlockHeight.load(), strHash);
            return true;
        }
    }

    const auto tip_mn_list = m_chainman.ActiveEvo().dmnman->GetListAtChainTip();
    // Which of a masternode's triggers pass the rate check depends on the order a node received them
    // in, which the masternode can choose per peer. Every node must accept a trigger the network may
    // fund, so masternode votes to fund it outweigh the rate limit.
    const auto has_funding_votes = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_store) {
        return govobj.GetObjectType() == GovernanceObject::TRIGGER && IsTriggerTimeInRange(govobj) &&
               OrphanVotesReachFundingThreshold(nHash, tip_mn_list);
    };

    bool fRateCheckBypassed = false;
    if (!MasternodeRateCheck(govobj, true, false, fRateCheckBypassed) && !has_funding_votes()) {
        LogPrint(BCLog::GOBJECT, "MNGOVERNANCEOBJECT -- masternode rate check failed - %s - (current block height %d) \n",
                 strHash, nCachedBlockHeight.load());
        return true;
    }

    std::string strError;
    // CHECK OBJECT AGAINST LOCAL BLOCKCHAIN

    bool fMissingConfirmations = false;
    bool fIsValid = govobj.IsValidLocally(tip_mn_list, m_chainman, m_collateral, strError, fMissingConfirmations, true);

    bool unused_rcb;
    if (fRateCheckBypassed && fIsValid && !MasternodeRateCheck(govobj, true, true, unused_rcb) && !has_funding_votes()) {
        LogPrint(BCLog::GOBJECT,
                 "MNGOVERNANCEOBJECT -- masternode rate check failed (after signature verification) - %s - (current "
                 "block height %d)\n",
                 strHash, nCachedBlockHeight.load());
        return true;
    }

    if (!fIsValid && (govobj.LacksLatticeKey(tip_mn_list, *m_chainman.ActiveEvo().dmnman) ||
                      govobj.IsSignedForOtherKeys(tip_mn_list))) {
        LogPrint(BCLog::GOBJECT, "MNGOVERNANCEOBJECT -- %s cannot be judged against the keys its masternode has at the tip, strError = %s\n",
                 strHash, strError);
        return true;
    }

    if (!fIsValid) {
        if (fMissingConfirmations) {
            AddPostponedObjectInternal(govobj);
            LogPrintf("MNGOVERNANCEOBJECT -- Not enough fee confirmations for: %s, strError = %s\n", strHash, strError);
            return true;
        } else {
            LogPrint(BCLog::GOBJECT, "MNGOVERNANCEOBJECT -- Governance object is invalid - %s\n", strError);
            return false;
        }
    }

    AddGovernanceObjectInternal(govobj, peer_str);
    return true;
}

bool CGovernanceManager::OrphanVotesReachFundingThreshold(const uint256& nHash, const CDeterministicMNList& tip_mn_list)
{
    AssertLockHeld(cs_store);

    std::vector<governance::OrphanVote> orphan_votes;
    cmmapOrphanVotes.GetAll(nHash, orphan_votes);
    cmmapOrphanVotesLattice.GetAll(nHash, orphan_votes);

    struct YesVote {
        const CGovernanceVote& vote;
        int weight{0};
    };
    std::vector<YesVote> yes_votes;
    std::set<COutPoint> voters;
    int max_weight{0};
    const auto now{Now<NodeSeconds>()};
    for (const auto& orphan_vote : orphan_votes) {
        const auto& vote{orphan_vote.vote};
        if (orphan_vote.expiration < now || vote.GetSignal() != VOTE_SIGNAL_FUNDING ||
            vote.GetOutcome() != VOTE_OUTCOME_YES) {
            continue;
        }
        const auto dmn{tip_mn_list.GetMNByCollateral(vote.GetMasternodeOutpoint())};
        if (!dmn) continue;
        const int weight{GetMnType(dmn->nType).voting_weight};
        yes_votes.push_back({vote, weight});
        if (voters.insert(vote.GetMasternodeOutpoint()).second) {
            max_weight += weight;
        }
    }

    // Same threshold as GetApprovedProposals() and CGovernanceObject::UpdateSentinelVariables()
    const int weighted_mn_count = tip_mn_list.GetCounts().m_valid_weighted;
    const int threshold{std::max(Params().GetConsensus().nGovernanceMinQuorum, weighted_mn_count / 10)};
    if (max_weight < threshold) return false;

    // Votes on triggers are signed with the operator key. Verify signatures only once enough weight is
    // there, and only one vote per masternode, so the work is bounded by the number of masternodes.
    voters.clear();
    int weight{0};
    for (const auto& yes_vote : yes_votes) {
        if (!voters.insert(yes_vote.vote.GetMasternodeOutpoint()).second) continue;
        if (!yes_vote.vote.IsValid(tip_mn_list, /*useVotingKey=*/false, m_chainman.ActiveEvo().dmnman.get())) continue;
        weight += yes_vote.weight;
        if (weight >= threshold) return true;
    }
    return false;
}

void CGovernanceManager::CheckOrphanVotes(const std::shared_ptr<CGovernanceObject>& govobj)
{
    AssertLockHeld(cs_store);
    AssertLockNotHeld(cs_relay);

    uint256 nHash = Assert(govobj)->GetHash();
    std::vector<governance::OrphanVote> orphan_votes;
    cmmapOrphanVotes.GetAll(nHash, orphan_votes);
    cmmapOrphanVotesLattice.GetAll(nHash, orphan_votes);
    // Rate checks are off below, so apply each masternode's newest vote first: its older votes are then
    // rejected as obsolete before they are verified or relayed.
    std::vector<std::reference_wrapper<const governance::OrphanVote>> newest_first(orphan_votes.begin(),
                                                                                   orphan_votes.end());
    std::ranges::sort(newest_first, std::ranges::greater{}, [](const governance::OrphanVote& orphan_vote) {
        return std::pair{orphan_vote.vote.GetTimestamp(), orphan_vote.vote.GetOutcome()};
    });

    ScopedLockBool guard(cs_store, fRateChecksEnabled, false);

    const auto now{Now<NodeSeconds>()};
    const auto tip_mn_list = m_chainman.ActiveEvo().dmnman->GetListAtChainTip();
    for (const governance::OrphanVote& orphan_vote : newest_first) {
        const auto& vote = orphan_vote.vote;
        bool fRemove = false;
        CGovernanceException e;
        if (orphan_vote.expiration < now) {
            fRemove = true;
        } else if (govobj->ProcessVote(m_mn_metaman, m_chainman.m_options.signals, fRateChecksEnabled, tip_mn_list, vote, e, m_chainman.ActiveEvo().dmnman.get())) {
            if (cmapVoteToObject.Insert(vote.GetHash(), govobj)) {
                RelayVote(vote);
            }
            fRemove = true;
        }
        if (fRemove) {
            (IsLatticeSigned(vote) ? cmmapOrphanVotesLattice : cmmapOrphanVotes).Erase(nHash, orphan_vote);
        }
    }
}

void CGovernanceManager::AddGovernanceObjectInternal(CGovernanceObject& insert_obj, const std::string& peer_str)
{
    AssertLockHeld(::cs_main);
    AssertLockHeld(cs_store);
    AssertLockNotHeld(cs_relay);

    uint256 nHash = insert_obj.GetHash();
    std::string strHash = nHash.ToString();

    const auto tip_mn_list = m_chainman.ActiveEvo().dmnman->GetListAtChainTip();

    // UPDATE CACHED VARIABLES FOR THIS OBJECT AND ADD IT TO OUR MANAGED DATA

    insert_obj.UpdateSentinelVariables(tip_mn_list); //this sets local vars in object

    std::string strError;

    // MAKE SURE THIS OBJECT IS OK

    if (!insert_obj.IsValidLocally(tip_mn_list, m_chainman, m_collateral, strError, true)) {
        LogPrint(BCLog::GOBJECT, "CGovernanceManager::AddGovernanceObject -- invalid governance object - %s - (nCachedBlockHeight %d) \n", strError, nCachedBlockHeight);
        return;
    }

    LogPrint(BCLog::GOBJECT, "CGovernanceManager::AddGovernanceObject -- Adding object: hash = %s, type = %d\n", nHash.ToString(),
             std23::to_underlying(insert_obj.GetObjectType()));

    // INSERT INTO OUR GOVERNANCE OBJECT MEMORY
    // IF WE HAVE THIS OBJECT ALREADY, WE DON'T WANT ANOTHER COPY
    auto [emplace_ret, emplace_status] = mapObjects.emplace(nHash, std::make_shared<CGovernanceObject>(insert_obj));

    if (!emplace_status) {
        LogPrint(BCLog::GOBJECT, "CGovernanceManager::AddGovernanceObject -- already have governance object %s\n", nHash.ToString());
        return;
    }

    // SHOULD WE ADD THIS OBJECT TO ANY OTHER MANAGERS?

    auto& [_, govobj] = *emplace_ret;
    LogPrint(BCLog::GOBJECT, "CGovernanceManager::AddGovernanceObject -- Before trigger block, GetDataAsPlainString = %s, nObjectType = %d\n",
                Assert(govobj)->GetDataAsPlainString(), std23::to_underlying(govobj->GetObjectType()));

    if (govobj->GetObjectType() == GovernanceObject::TRIGGER && !m_superblocks.AddTrigger(govobj, nCachedBlockHeight)) {
        LogPrint(BCLog::GOBJECT, "CGovernanceManager::AddGovernanceObject -- undo adding invalid trigger object: hash = %s\n", nHash.ToString());
        govobj->PrepareDeletion(GetTime<std::chrono::seconds>().count());
        return;
    }

    // Count only triggers we keep. Counting rejected ones would let a masternode use up its
    // allowance on chosen nodes alone, with triggers that are never relayed, and so decide
    // which nodes can accept its later triggers.
    MasternodeRateUpdate(*govobj);

    // Only objects we keep may be announced. Scheduling this before the AddTrigger
    // check would make us re-announce, and serve on GETDATA, a trigger we just
    // undid and marked for deletion.
    ScheduleTriggerRelay(*govobj);

    LogPrint(BCLog::GOBJECT, "CGovernanceManager::AddGovernanceObject -- %s new, received from peer %s\n", strHash, peer_str);
    RelayObject(*govobj);

    m_mn_sync.BumpAssetLastTime("CGovernanceManager::AddGovernanceObject");

    // WE MIGHT HAVE PENDING/ORPHAN VOTES FOR THIS OBJECT

    CheckOrphanVotes(govobj);

    // SEND NOTIFICATION TO SCRIPT/ZMQ
    if (m_chainman.m_options.signals) {
        m_chainman.m_options.signals->NotifyGovernanceObject(std::make_shared<const Governance::Object>(govobj->Object()), nHash.ToString());
    }
    uiInterface.NotifyGovernanceChanged();
}

void CGovernanceManager::AddGovernanceObject(CGovernanceObject& govobj, const std::string& peer_str)
{
    LOCK2(::cs_main, cs_store);
    AddGovernanceObjectInternal(govobj, peer_str);
}

void CGovernanceManager::AddGovernanceObjectForTesting(const CGovernanceObject& govobj)
{
    AssertLockNotHeld(cs_store);
    LOCK(cs_store);
    mapObjects.emplace(govobj.GetHash(), std::make_shared<CGovernanceObject>(govobj));
}

void CGovernanceManager::CheckAndRemove()
{
    AssertLockNotHeld(cs_store);
    assert(m_mn_metaman.IsValid());

    // Return on initial sync, spammed the debug.log and provided no use
    if (!m_mn_sync.IsBlockchainSynced()) return;

    LogPrint(BCLog::GOBJECT, "CGovernanceManager::UpdateCachesAndClean\n");

    const auto tip_mn_list = m_chainman.ActiveEvo().dmnman->GetListAtChainTip();

    {
    LOCK2(::cs_main, cs_store);

    ScopedLockBool guard(cs_store, fRateChecksEnabled, false);

    // Clean up expired orphan votes
    const auto now{Now<NodeSeconds>()};
    for (vote_cmm_t* cache : {&cmmapOrphanVotes, &cmmapOrphanVotesLattice}) {
        const vote_cmm_t::list_t& items = cache->GetItemList();
        for (auto it = items.begin(); it != items.end();) {
            auto prevIt = it;
            ++it;
            if (prevIt->value.expiration < now) {
                cache->Erase(prevIt->key, prevIt->value);
            }
        }
    }

    // Clean up any expired or invalid triggers
    m_superblocks.Clean(nCachedBlockHeight);

    const auto nNow = GetTime<std::chrono::seconds>();
    for (auto it = mapObjects.begin(); it != mapObjects.end();) {
        auto [nHash, pObj] = *it;
        std::string strHash = nHash.ToString();

        // IF CACHE IS NOT DIRTY, WHY DO THIS?
        if (Assert(pObj)->IsSetDirtyCache()) {
            // UPDATE LOCAL VALIDITY AGAINST CRYPTO DATA
            pObj->UpdateLocalValidity(tip_mn_list, m_chainman);

            // UPDATE SENTINEL SIGNALING VARIABLES
            pObj->UpdateSentinelVariables(tip_mn_list);
        }

        // IF DELETE=TRUE, THEN CLEAN THE MESS UP!

        // Read the flags before the deletion time: another thread can mark the object for deletion
        // at any point, and a flag read after a zero deletion time would skip GOVERNANCE_DELETION_DELAY.
        const bool fCachedDelete{pObj->IsSetCachedDelete()};
        const bool fExpired{pObj->IsSetExpired()};
        const int64_t nDeletionTime{pObj->GetDeletionTime()};
        const auto nTimeSinceDeletion = nNow - std::chrono::seconds{nDeletionTime};

        LogPrint(BCLog::GOBJECT, "CGovernanceManager::UpdateCachesAndClean -- Checking object for deletion: %s, deletion time = %d, time since deletion = %d, delete flag = %d, expired flag = %d\n",
            strHash, nDeletionTime, nTimeSinceDeletion.count(), fCachedDelete, fExpired);

        if ((fCachedDelete || fExpired) && (nTimeSinceDeletion >= GOVERNANCE_DELETION_DELAY)) {
            LogPrint(BCLog::GOBJECT, "CGovernanceManager::UpdateCachesAndClean -- erase obj %s\n", nHash.ToString());
            m_mn_metaman.RemoveGovernanceObject(pObj->GetHash());

            // Remove vote references
            const object_ref_cm_t::list_t& listItems = cmapVoteToObject.GetItemList();
            for (auto lit = listItems.begin(); lit != listItems.end();) {
                if (lit->value == pObj) {
                    uint256 nKey = lit->key;
                    ++lit;
                    cmapVoteToObject.Erase(nKey);
                } else {
                    ++lit;
                }
            }

            int64_t nTimeExpired{0};

            if (pObj->GetObjectType() == GovernanceObject::PROPOSAL) {
                // keep hashes of deleted proposals forever
                nTimeExpired = std::numeric_limits<int64_t>::max();
            } else {
                int64_t nSuperblockCycleSeconds = Params().GetConsensus().nSuperblockCycle * Params().GetConsensus().nPowTargetSpacing;
                nTimeExpired = (std::chrono::seconds{pObj->GetCreationTime()} +
                                std::chrono::seconds{2 * nSuperblockCycleSeconds} + GOVERNANCE_DELETION_DELAY)
                                   .count();
            }

            mapErasedGovernanceObjects.insert(std::make_pair(nHash, nTimeExpired));
            if (pObj->GetObjectType() == GovernanceObject::TRIGGER) {
                m_superblocks.RemoveTrigger(nHash);
            }
            mapObjects.erase(it++);
        } else {
            if (pObj->GetObjectType() == GovernanceObject::PROPOSAL) {
                std::string strValidationError;
                if (!governance::ValidateProposal(pObj->GetDataAsHexString(), strValidationError)) {
                    LogPrint(BCLog::GOBJECT, "CGovernanceManager::UpdateCachesAndClean -- set for deletion expired obj %s\n", strHash);
                    pObj->PrepareDeletion(nNow.count());
                }
            }
            ++it;
        }
    }

    // forget about expired deleted objects
    for (auto s_it = mapErasedGovernanceObjects.begin(); s_it != mapErasedGovernanceObjects.end();) {
        if (s_it->second < nNow.count()) {
            mapErasedGovernanceObjects.erase(s_it++);
        } else {
            ++s_it;
        }
    }

    }

    LogPrint(BCLog::GOBJECT, "CGovernanceManager::UpdateCachesAndClean -- %s\n", ToString());
}

std::vector<CInv> CGovernanceManager::FetchRelayInventory()
{
    std::vector<CInv> ret;
    LOCK(cs_relay);
    swap(ret, m_relay_invs);
    return ret;
}

std::shared_ptr<const CGovernanceObject> CGovernanceManager::FindConstGovernanceObject(const uint256& nHash) const
{
    LOCK(cs_store);
    return FindConstGovernanceObjectInternal(nHash);
}

std::shared_ptr<const CGovernanceObject> CGovernanceManager::FindConstGovernanceObjectInternal(const uint256& nHash) const
{
    AssertLockHeld(cs_store);

    auto it = mapObjects.find(nHash);
    if (it != mapObjects.end()) return (it->second);

    return nullptr;
}

std::shared_ptr<CGovernanceObject> CGovernanceManager::FindGovernanceObject(const uint256& nHash)
{
    AssertLockNotHeld(cs_store);
    LOCK(cs_store);
    return FindGovernanceObjectInternal(nHash);
}

std::shared_ptr<CGovernanceObject> CGovernanceManager::FindGovernanceObjectInternal(const uint256& nHash)
{
    AssertLockHeld(cs_store);
    auto it = mapObjects.find(nHash);
    if (it != mapObjects.end()) return it->second;
    return nullptr;
}

std::shared_ptr<CGovernanceObject> CGovernanceManager::FindGovernanceObjectByDataHash(const uint256 &nDataHash)
{
    AssertLockNotHeld(cs_store);
    LOCK(cs_store);
    for (const auto& [nHash, govobj] : mapObjects) {
        if (Assert(govobj)->GetDataHash() == nDataHash) return govobj;
    }
    return nullptr;
}

std::vector<CGovernanceVote> CGovernanceManager::GetCurrentVotes(const uint256& nParentHash, const COutPoint& mnCollateralOutpointFilter) const
{
    LOCK(cs_store);
    std::vector<CGovernanceVote> vecResult;

    // Find the governance object or short-circuit.
    auto it = mapObjects.find(nParentHash);
    if (it == mapObjects.end()) return vecResult;
    const auto& govobj = *Assert(it->second);

    const auto tip_mn_list = m_chainman.ActiveEvo().dmnman->GetListAtChainTip();
    std::map<COutPoint, CDeterministicMNCPtr> mapMasternodes;
    if (mnCollateralOutpointFilter.IsNull()) {
        tip_mn_list.ForEachMNShared(/*onlyValid=*/false,
                                    [&](const auto& dmn) { mapMasternodes.emplace(dmn->collateralOutpoint, dmn); });
    } else {
        auto dmn = tip_mn_list.GetMNByCollateral(mnCollateralOutpointFilter);
        if (dmn) {
            mapMasternodes.emplace(dmn->collateralOutpoint, dmn);
        }
    }

    // Loop through each MN collateral outpoint and get the votes for the `nParentHash` governance object
    for (const auto& [outpoint, _] : mapMasternodes) {
        // get a vote_rec_t from the govobj
        vote_rec_t voteRecord;
        if (!govobj.GetCurrentMNVotes(outpoint, voteRecord)) continue;

        for (const auto& [signal, vote_instance] : voteRecord.mapInstances) {
            CGovernanceVote vote{outpoint, nParentHash, static_cast<vote_signal_enum_t>(signal), vote_instance.eOutcome};
            vote.SetTime(vote_instance.nCreationTime);
            vecResult.push_back(vote);
        }
    }

    return vecResult;
}

void CGovernanceManager::GetAllNewerThan(std::vector<CGovernanceObject>& objs, int64_t nMoreThanTime,
                                          bool include_postponed) const
{
    LOCK(cs_store);

    for (const auto& [_, govobj] : mapObjects) {
        if (Assert(govobj)->GetCreationTime() < nMoreThanTime) {
            continue;
        }
        objs.push_back(*govobj);
    }

    if (include_postponed) {
        for (const auto& [_, govobj] : mapPostponedObjects) {
            if (Assert(govobj)->GetCreationTime() < nMoreThanTime) {
                continue;
            }
            objs.push_back(*govobj);
        }
    }
}

bool CGovernanceManager::ConfirmInventoryRequest(const CInv& inv)
{
    AssertLockNotHeld(cs_store);

    // do not request objects until it's time to sync
    if (!m_mn_sync.IsBlockchainSynced()) return false;

    LOCK(cs_store);

    LogPrint(BCLog::GOBJECT, "CGovernanceManager::ConfirmInventoryRequest inv = %s\n", inv.ToString());

    // First check if we've already recorded this object
    switch (inv.type) {
    case MSG_GOVERNANCE_OBJECT: {
        if (mapObjects.count(inv.hash) == 1 || mapPostponedObjects.count(inv.hash) == 1) {
            LogPrint(BCLog::GOBJECT, "CGovernanceManager::ConfirmInventoryRequest already have governance object, returning false\n");
            return false;
        }
        if (m_oversized_triggers.exists(inv.hash)) {
            LogPrint(BCLog::GOBJECT,
                     "CGovernanceManager::ConfirmInventoryRequest trigger is too large, returning false\n");
            return false;
        }
        break;
    }
    case MSG_GOVERNANCE_OBJECT_VOTE: {
        if (cmapVoteToObject.HasKey(inv.hash)) {
            LogPrint(BCLog::GOBJECT, "CGovernanceManager::ConfirmInventoryRequest already have governance vote, returning false\n");
            return false;
        }
        break;
    }
    default:
        LogPrint(BCLog::GOBJECT, "CGovernanceManager::ConfirmInventoryRequest unknown type, returning false\n");
        return false;
    }

    // We don't have it and it's a known type: signal that we want to fetch it.
    // The net-layer per-peer request tracker records the pending request; acceptance
    // of the eventual response is gated on that tracker (see NetGovernance::ProcessMessage).
    return true;
}

std::vector<CInv> CGovernanceManager::GetSyncableVoteInvs(const uint256& nProp, const CBloomFilter& filter) const
{
    LOCK(cs_store);

    auto it = mapObjects.find(nProp);
    if (it == mapObjects.end()) {
        return {};
    }

    if (!IsSyncableObject(it->second)) {
        return {};
    }

    std::vector<CInv> invs;
    const auto tip_mn_list = m_chainman.ActiveEvo().dmnman->GetListAtChainTip();

    const auto& govobj = *Assert(it->second);
    LOCK(govobj.cs);
    // Visit the stored votes in place: CheckSignature memoises its verdict on
    // the vote instance, and a GetVotes() copy would discard that memo, so every
    // walk would pay a fresh ECDSA recovery or BLS pairing per vote.
    invs.reserve(govobj.GetVoteFile().GetVoteCount());
    govobj.GetVoteFile().ForEachVote([&](const CGovernanceVote& vote) {
        uint256 nVoteHash = vote.GetHash();

        bool onlyVotingKeyAllowed = govobj.GetObjectType() == GovernanceObject::PROPOSAL && vote.GetSignal() == VOTE_SIGNAL_FUNDING;

        if (filter.contains(nVoteHash) || !vote.IsValid(tip_mn_list, onlyVotingKeyAllowed, m_chainman.ActiveEvo().dmnman.get())) {
            return;
        }
        invs.emplace_back(MSG_GOVERNANCE_OBJECT_VOTE, nVoteHash);
    });

    return invs;
}

std::vector<CInv> CGovernanceManager::GetSyncableObjectInvs() const
{
    LOCK(cs_store);

    std::vector<CInv> invs;
    invs.reserve(mapObjects.size());

    for (const auto& [nHash, govobj] : mapObjects) {
        if (!IsSyncableObject(govobj)) {
            continue;
        }
        invs.emplace_back(MSG_GOVERNANCE_OBJECT, nHash);
    }

    return invs;
}

void CGovernanceManager::MasternodeRateUpdate(const CGovernanceObject& govobj)
{
    AssertLockHeld(cs_store);

    if (govobj.GetObjectType() != GovernanceObject::TRIGGER) return;

    const COutPoint& masternodeOutpoint = govobj.GetMasternodeOutpoint();
    auto it = mapLastMasternodeObject.try_emplace(masternodeOutpoint, /*fStatusOKIn=*/true).first;

    it->second.triggerBuffer.AddTimestamp(govobj.GetCreationTime());
    it->second.fStatusOK = true;
}

void CGovernanceManager::ScheduleTriggerRelay(const CGovernanceObject& govobj)
{
    AssertLockHeld(cs_store);

    if (govobj.GetObjectType() != GovernanceObject::TRIGGER) return;

    // A trigger created this close to the future-deviation limit is still too new for
    // peers with a lagging clock to accept, so re-announce it once it has aged past
    // RELIABLE_PROPAGATION_TIME (see CheckPostponedObjects).
    if (govobj.GetCreationTime() >
        GetTime() + count_seconds(MAX_TIME_FUTURE_DEVIATION) - count_seconds(RELIABLE_PROPAGATION_TIME)) {
        setAdditionalRelayObjects.insert(govobj.GetHash());
    }
}

bool CGovernanceManager::MasternodeRateCheck(const CGovernanceObject& govobj, bool fUpdateFailStatus)
{
    LOCK(cs_store);
    bool fRateCheckBypassed;
    return MasternodeRateCheck(govobj, fUpdateFailStatus, true, fRateCheckBypassed);
}

bool CGovernanceManager::MasternodeRateCheck(const CGovernanceObject& govobj, bool fUpdateFailStatus, bool fForce, bool& fRateCheckBypassed)
{
    AssertLockHeld(cs_store);

    fRateCheckBypassed = false;

    if (!fRateChecksEnabled) {
        return true;
    }

    if (govobj.GetObjectType() != GovernanceObject::TRIGGER) {
        return true;
    }

    if (!IsTriggerTimeInRange(govobj)) {
        return false;
    }

    const COutPoint& masternodeOutpoint = govobj.GetMasternodeOutpoint();
    const std::string strHash = govobj.GetHash().ToString();
    const auto superblock_cycle{Params().GetConsensus().nSuperblockCycle * Params().GetConsensus().PowTargetSpacing()};

    auto it = mapLastMasternodeObject.find(masternodeOutpoint);
    if (it == mapLastMasternodeObject.end()) return true;

    if (it->second.fStatusOK && !fForce) {
        fRateCheckBypassed = true;
        return true;
    }

    // Allow 1 trigger per mn per cycle, with a small fudge factor
    double dMaxRate = 2 * 1.1 / static_cast<double>(count_seconds(superblock_cycle));

    // Temporary copy to check rate after new timestamp is added
    CRateCheckBuffer buffer = it->second.triggerBuffer;

    buffer.AddTimestamp(govobj.GetCreationTime());
    double dRate = buffer.GetRate();

    if (dRate < dMaxRate) {
        return true;
    }

    LogPrint(BCLog::GOBJECT, "CGovernanceManager::MasternodeRateCheck -- Rate too high: object hash = %s, masternode = %s, object timestamp = %d, rate = %f, max rate = %f\n",
        strHash, masternodeOutpoint.ToStringShort(), govobj.GetCreationTime(), dRate, dMaxRate);

    if (fUpdateFailStatus) {
        it->second.fStatusOK = false;
    }

    return false;
}

bool CGovernanceManager::ProcessVoteAndRelay(const CGovernanceVote& vote, CGovernanceException& exception)
{
    AssertLockNotHeld(cs_store);
    AssertLockNotHeld(cs_relay);
    uint256 hashToRequest; // Ignored for local votes (no peer to request from)
    bool fOK = ProcessVote(vote, exception, hashToRequest);
    if (fOK) {
        RelayVote(vote);
    }
    return fOK;
}

bool CGovernanceManager::ProcessVote(const CGovernanceVote& vote, CGovernanceException& exception,
                                     uint256& hashToRequest)
{
    AssertLockNotHeld(cs_store);
    hashToRequest = uint256{};

    LOCK(cs_store);
    const auto tip_mn_list{m_chainman.ActiveEvo().dmnman->GetListAtChainTip()};
    uint256 nHashVote = vote.GetHash();
    uint256 nHashGovobj = vote.GetParentHash();

    if (cmapVoteToObject.HasKey(nHashVote)) {
        LogPrint(BCLog::GOBJECT, "CGovernanceObject::%s -- skipping known valid vote %s for object %s\n", __func__,
            nHashVote.ToString(), nHashGovobj.ToString());
        return false;
    }

    auto it = mapObjects.find(nHashGovobj);
    if (it == mapObjects.end()) {
        if (!vote.IsValidForUnknownParent(tip_mn_list, m_chainman.ActiveEvo().dmnman.get())) {
            std::string msg{strprintf("CGovernanceManager::%s -- Invalid vote for unknown parent object %s, MN outpoint = %s, vote hash = %s",
                __func__, nHashGovobj.ToString(), vote.GetMasternodeOutpoint().ToStringShort(), nHashVote.ToString())};
            LogPrint(BCLog::GOBJECT, "%s\n", msg);
            const int penalty{tip_mn_list.IsCollateralAlias(vote.GetMasternodeOutpoint()) ? 0 : 20};
            const bool unscored{vote.LacksLatticeKey(tip_mn_list, m_chainman.ActiveEvo().dmnman.get()) ||
                                vote.IsSignedForOtherKeys(tip_mn_list)};
            exception = unscored ? CGovernanceException(msg, GOVERNANCE_EXCEPTION_WARNING)
                                 : CGovernanceException(msg, GOVERNANCE_EXCEPTION_PERMANENT_ERROR, penalty);
            return false;
        }
        std::string msg{strprintf("CGovernanceManager::%s -- Unknown parent object %s, MN outpoint = %s", __func__,
            nHashGovobj.ToString(), vote.GetMasternodeOutpoint().ToStringShort())};
        // No penalty: the vote is signed by a masternode, it just arrived before its parent object,
        // which routinely happens during governance sync. Misbehaviour scores never decay.
        exception = CGovernanceException(msg, GOVERNANCE_EXCEPTION_WARNING);
        if (const auto now{Now<NodeSeconds>()}; vote.Time() >= now - MAX_ORPHAN_VOTE_AGE) {
            InsertOrphanVote(IsLatticeSigned(vote) ? cmmapOrphanVotesLattice : cmmapOrphanVotes, tip_mn_list,
                             governance::OrphanVote{vote, now + GOVERNANCE_ORPHAN_EXPIRATION_TIME},
                             m_chainman.ActiveEvo().dmnman.get());
        }
        // Ask every peer that relays the vote, even if we already hold it: the first one asked may not deliver
        hashToRequest = nHashGovobj;
        LogPrint(BCLog::GOBJECT, "%s\n", msg);
        return false;
    }

    auto& govobj = *Assert(it->second);

    if (govobj.IsSetCachedDelete() || govobj.IsSetExpired()) {
        LogPrint(BCLog::GOBJECT, "CGovernanceObject::%s -- ignoring vote for expired or deleted object, hash = %s\n",
            __func__, nHashGovobj.ToString());
        return false;
    }

    bool fOk = govobj.ProcessVote(m_mn_metaman, m_chainman.m_options.signals, fRateChecksEnabled, tip_mn_list, vote, exception,
                                  m_chainman.ActiveEvo().dmnman.get(), AcceptsLatticeSignatures());
    if (fOk) {
        fOk = cmapVoteToObject.Insert(nHashVote, it->second);
    }
    return fOk;
}

void CGovernanceManager::CheckPostponedObjects()
{
    AssertLockHeld(::cs_main);
    AssertLockHeld(cs_store);
    AssertLockNotHeld(cs_relay);
    if (!m_mn_sync.IsSynced()) return;

    // Check postponed proposals
    for (auto it = mapPostponedObjects.begin(); it != mapPostponedObjects.end();) {
        const uint256& nHash = it->first;
        auto& govobj = *Assert(it->second);

        assert(govobj.GetObjectType() != GovernanceObject::TRIGGER);

        std::string strError;
        bool fMissingConfirmations;
        if (govobj.IsCollateralValid(m_collateral, m_chainman, strError, fMissingConfirmations)) {
            if (govobj.IsValidLocally(m_chainman.ActiveEvo().dmnman->GetListAtChainTip(), m_chainman, /*collateral=*/nullptr, strError, false)) {
                AddGovernanceObjectInternal(govobj, "<postponed>");
            } else {
                LogPrint(BCLog::GOBJECT, "CGovernanceManager::CheckPostponedObjects -- %s invalid\n", nHash.ToString());
            }

        } else if (fMissingConfirmations) {
            // wait for more confirmations
            ++it;
            continue;
        }

        // remove processed or invalid object from the queue
        mapPostponedObjects.erase(it++);
    }


    // Perform additional relays for triggers
    const auto now{std::chrono::time_point_cast<std::chrono::seconds>(NodeClock::now())};
    const auto superblock_cycle{Params().GetConsensus().nSuperblockCycle * Params().GetConsensus().PowTargetSpacing()};

    for (auto it = setAdditionalRelayObjects.begin(); it != setAdditionalRelayObjects.end();) {
        auto itObject = mapObjects.find(*it);
        if (itObject != mapObjects.end()) {
            const auto& govobj = *Assert(itObject->second);

            const auto timestamp{govobj.CreationTime()};

            const bool fValid{timestamp <= now + MAX_TIME_FUTURE_DEVIATION &&
                              timestamp >= now - 2 * superblock_cycle};
            const bool fReady{timestamp <= now + MAX_TIME_FUTURE_DEVIATION - RELIABLE_PROPAGATION_TIME};

            if (fValid) {
                if (fReady) {
                    LogPrint(BCLog::GOBJECT, "CGovernanceManager::CheckPostponedObjects -- additional relay: hash = %s\n", govobj.GetHash().ToString());
                    RelayObject(govobj);
                } else {
                    it++;
                    continue;
                }
            }

        } else {
            LogPrint(BCLog::GOBJECT, "CGovernanceManager::CheckPostponedObjects -- additional relay of unknown object: %s\n", it->ToString());
        }

        setAdditionalRelayObjects.erase(it++);
    }
}

CBloomFilter CGovernanceManager::GetVoteBloomFilter(const uint256& nHash) const
{
    LOCK(cs_store);

    auto pObj = FindConstGovernanceObjectInternal(nHash);
    if (!pObj) {
        return CBloomFilter{};
    }

    CBloomFilter filter(Params().GetConsensus().nGovernanceFilterElements, GOVERNANCE_FILTER_FP_RATE,
                        GetRand<int>(/*nMax=*/999999), BLOOM_UPDATE_ALL);

    std::vector<CGovernanceVote> vecVotes = WITH_LOCK(pObj->cs, return pObj->GetVoteFile().GetVotes());
    for (const auto& vote : vecVotes) {
        filter.insert(vote.GetHash());
    }

    return filter;
}

CDeterministicMNManager& CGovernanceManager::GetMNManager() { return *m_chainman.ActiveEvo().dmnman; }

std::pair<std::vector<uint256>, std::vector<uint256>> CGovernanceManager::FetchGovernanceObjectVotes(
    size_t nPeersPerHashMax, int64_t nNow, std::map<uint256, std::map<CService, int64_t>>& mapAskedRecently) const
{
    std::vector<uint256> vTriggerObjHashes;
    std::vector<uint256> vOtherObjHashes;
    {
        LOCK(cs_store);

        for (const auto& [nHash, govobj] : mapObjects) {
            if (Assert(govobj)->IsSetCachedDelete()) continue;
            if (auto asked_it = mapAskedRecently.find(nHash); asked_it != mapAskedRecently.end()) {
                auto& asked_peers = asked_it->second;
                std::erase_if(asked_peers, [&](const auto& asked) { return asked.second < nNow; });
                if (asked_peers.size() >= nPeersPerHashMax) continue;
            }

            if (govobj->GetObjectType() == GovernanceObject::TRIGGER) {
                vTriggerObjHashes.push_back(nHash);
            } else {
                vOtherObjHashes.push_back(nHash);
            }
        }
    }
    return {vTriggerObjHashes, vOtherObjHashes};
}

void CGovernanceManager::RebuildIndexes()
{
    AssertLockHeld(cs_store);

    cmapVoteToObject.Clear();
    for (auto& [_, govobj] : mapObjects) {
        assert(govobj);
        std::vector<CGovernanceVote> vecVotes = WITH_LOCK(govobj->cs, return govobj->GetVoteFile().GetVotes());
        for (const auto& vecVote : vecVotes) {
            cmapVoteToObject.Insert(vecVote.GetHash(), govobj);
        }
    }
}

void CGovernanceManager::InitOnLoad()
{
    {
    LOCK(cs_store);
    const auto start{SteadyClock::now()};
    LogPrintf("Preparing masternode indexes and governance triggers...\n");
    RebuildIndexes();

    const int64_t nNow = GetTime<std::chrono::seconds>().count();
    for (auto& [_, govobj] : mapObjects) {
        if (Assert(govobj)->GetObjectType() != GovernanceObject::TRIGGER) continue;
        if (!m_superblocks.AddTrigger(govobj, nCachedBlockHeight)) {
            govobj->PrepareDeletion(nNow);
        }
    }
    LogPrintf("Masternode indexes and governance triggers prepared  %dms\n",
              Ticks<std::chrono::milliseconds>(SteadyClock::now() - start));
    }
    LogPrintf("     %s\n", ToString());
}

void GovernanceStore::Clear()
{
    LOCK(cs_store);
    mapObjects.clear();
    mapErasedGovernanceObjects.clear();
    cmmapOrphanVotes.Clear();
    cmmapOrphanVotesLattice.Clear();
    mapLastMasternodeObject.clear();
    lastMNListForVotingKeys = std::make_shared<CDeterministicMNList>();
}

void CGovernanceManager::Clear()
{
    AssertLockNotHeld(cs_store);
    LogPrint(BCLog::GOBJECT, "Governance object manager was cleared\n");
    GovernanceStore::Clear();
    nTimeLastDiff = 0;
    nCachedBlockHeight = 0;
    cmapVoteToObject.Clear();
    mapPostponedObjects.clear();
    setAdditionalRelayObjects.clear();
    fRateChecksEnabled = true;
    m_superblocks.Clear();
}

std::string GovernanceStore::ToString() const
{
    LOCK(cs_store);

    int nProposalCount = 0;
    int nTriggerCount = 0;
    int nOtherCount = 0;

    for (const auto& [_, govobj] : mapObjects) {
        switch (Assert(govobj)->GetObjectType()) {
        case GovernanceObject::PROPOSAL:
            nProposalCount++;
            break;
        case GovernanceObject::TRIGGER:
            nTriggerCount++;
            break;
        default:
            nOtherCount++;
            break;
        }
    }

    return strprintf("Governance Objects: %d (Proposals: %d, Triggers: %d, Other: %d; Erased: %d)",
        static_cast<int>(mapObjects.size()),
        nProposalCount, nTriggerCount, nOtherCount, static_cast<int>(mapErasedGovernanceObjects.size()));
}

std::string CGovernanceManager::ToString() const
{
    AssertLockNotHeld(cs_store);
    return strprintf("%s, Votes: %d", GovernanceStore::ToString(), static_cast<int>(cmapVoteToObject.GetSize()));
}

UniValue CGovernanceManager::ToJson() const
{
    LOCK(cs_store);

    int nProposalCount = 0;
    int nTriggerCount = 0;
    int nOtherCount = 0;

    for (const auto& [_, govobj] : mapObjects) {
        switch (Assert(govobj)->GetObjectType()) {
        case GovernanceObject::PROPOSAL:
            nProposalCount++;
            break;
        case GovernanceObject::TRIGGER:
            nTriggerCount++;
            break;
        default:
            nOtherCount++;
            break;
        }
    }

    UniValue jsonObj(UniValue::VOBJ);
    jsonObj.pushKV("objects_total", mapObjects.size());
    jsonObj.pushKV("proposals", nProposalCount);
    jsonObj.pushKV("triggers", nTriggerCount);
    jsonObj.pushKV("other", nOtherCount);
    jsonObj.pushKV("erased", mapErasedGovernanceObjects.size());
    jsonObj.pushKV("votes", cmapVoteToObject.GetSize());
    return jsonObj;
}

void CGovernanceManager::UpdatedBlockTip(const CBlockIndex* pindex)
{
    AssertLockNotHeld(cs_store);
    AssertLockNotHeld(cs_relay);
    // Note this gets called from ActivateBestChain without cs_main being held
    // so it should be safe to lock our mutex here without risking a deadlock
    // On the other hand it should be safe for us to access pindex without holding a lock
    // on cs_main because the CBlockIndex objects are dynamically allocated and
    // presumably never deleted.
    if (!pindex) {
        return;
    }
    UpdateLatticeSignatures(pindex);

    nCachedBlockHeight = pindex->nHeight;
    LogPrint(BCLog::GOBJECT, "CGovernanceManager::UpdatedBlockTip -- nCachedBlockHeight: %d\n", nCachedBlockHeight.load());

    LOCK2(::cs_main, cs_store);
    if (DeploymentDIP0003Enforced(pindex->nHeight, Params().GetConsensus())) {
        RemoveInvalidVotes();
    }

    CheckPostponedObjects();

    auto& dmnman{*m_chainman.ActiveEvo().dmnman};
    if (pindex->pprev == nullptr || !IsPqmnActiveAfter(pindex->pprev, m_chainman)) {
        m_superblocks.ExecuteBestSuperblock(dmnman.GetListAtChainTip(), pindex->nHeight);
        return;
    }
    if (!CSuperblock::IsValidBlockHeight(pindex->nHeight)) return;
    // The trigger that was paid is the one that counted against the list of the block's parent.
    // Where that list is not stored (the parent of a snapshot's base), the tip's is the nearest.
    CDeterministicMNList parent_list;
    try {
        parent_list = dmnman.GetListForBlock(pindex->pprev);
    } catch (const BlockDataUnavailableError&) {
        parent_list = dmnman.GetListAtChainTip();
    }
    m_superblocks.ExecuteBestSuperblock(parent_list, pindex->nHeight, &dmnman);
}

void CGovernanceManager::UpdateLatticeSignatures(const CBlockIndex* pindex)
{
    m_lattice_signatures = pindex != nullptr && IsPqmnActiveAfter(pindex, m_chainman);
}

void CGovernanceManager::RemoveInvalidVotes()
{
    AssertLockHeld(cs_store);

    if (!m_mn_sync.IsSynced()) {
        return;
    }

    const auto tip_mn_list = m_chainman.ActiveEvo().dmnman->GetListAtChainTip();
    auto diff = lastMNListForVotingKeys->BuildDiff(tip_mn_list);

    std::vector<COutPoint> changedKeyMNs;
    for (const auto& [internalId, pdmnState] : diff.updatedMNs) {
        auto newDmn = tip_mn_list.GetMNByInternalId(internalId);
        if (!Assume(newDmn)) {
            continue;
        }
        auto oldDmn = lastMNListForVotingKeys->GetMN(newDmn->proTxHash);
        if (!Assume(oldDmn)) {
            continue;
        }
        if ((pdmnState.fields & CDeterministicMNStateDiff::Field_keyIDVoting) && pdmnState.state.keyIDVoting != oldDmn->pdmnState->keyIDVoting) {
            changedKeyMNs.emplace_back(oldDmn->collateralOutpoint);
        } else if ((pdmnState.fields & CDeterministicMNStateDiff::Field_pubKeyOperator) && pdmnState.state.pubKeyOperator != oldDmn->pdmnState->pubKeyOperator) {
            changedKeyMNs.emplace_back(oldDmn->collateralOutpoint);
        } else if ((pdmnState.fields & CDeterministicMNStateDiff::Field_pq) &&
                   (pdmnState.state.pq.votingKeyId != oldDmn->pdmnState->pq.votingKeyId ||
                    pdmnState.state.pq.operatorKeyId != oldDmn->pdmnState->pq.operatorKeyId)) {
            // A lattice key was set, replaced or removed: what the key before it signed, lattice
            // or not, is no vote of this masternode any more
            changedKeyMNs.emplace_back(oldDmn->collateralOutpoint);
        }
    }
    for (const auto& id : diff.removedMns) {
        auto oldDmn = lastMNListForVotingKeys->GetMNByInternalId(id);
        if (!Assume(oldDmn)) {
            continue;
        }
        changedKeyMNs.emplace_back(oldDmn->collateralOutpoint);
    }

    for (const auto& outpoint : changedKeyMNs) {
        for (auto& [_, govobj] : mapObjects) {
            auto removed = Assert(govobj)->RemoveInvalidVotes(tip_mn_list, outpoint, m_chainman.ActiveEvo().dmnman.get());
            if (removed.empty()) {
                continue;
            }
            for (const auto& voteHash : removed) {
                cmapVoteToObject.Erase(voteHash);
                cmmapOrphanVotes.Erase(voteHash);
            }
        }
    }

    // store current MN list for the next run so that we can determine which keys changed
    lastMNListForVotingKeys = std::make_shared<CDeterministicMNList>(tip_mn_list);
}

std::vector<std::shared_ptr<const CGovernanceObject>> CGovernanceManager::GetApprovedProposals(
    const CDeterministicMNList& tip_mn_list)
{
    AssertLockNotHeld(cs_store);

    // Use std::vector of std::shared_ptr<const CGovernanceObject> because CGovernanceObject doesn't support move operations (needed for sorting the vector later)
    std::vector<std::shared_ptr<const CGovernanceObject>> ret{};

    // A proposal is considered passing if (YES votes) >= (Total Weight of Masternodes / 10),
    // count total valid (ENABLED) masternodes to determine passing threshold.
    const int nWeightedMnCount = tip_mn_list.GetCounts().m_valid_weighted;
    const int nAbsVoteReq = std::max(Params().GetConsensus().nGovernanceMinQuorum, nWeightedMnCount / 10);
    // A vote counts only if the keys in the list signed it, whether or not the votes of a
    // masternode whose keys changed have been cleaned up yet
    CDeterministicMNManager* const signers{AcceptsLatticeSignatures() ? m_chainman.ActiveEvo().dmnman.get() : nullptr};

    std::vector<std::pair<int, std::shared_ptr<const CGovernanceObject>>> approved;
    LOCK(cs_store);
    for (const auto& [_, govobj] : mapObjects) {
        // Skip all non-proposals objects
        if (Assert(govobj)->GetObjectType() != GovernanceObject::PROPOSAL) continue;
        // Skip non-passing proposals
        const int absYesCount = govobj->GetAbsoluteYesCount(tip_mn_list, VOTE_SIGNAL_FUNDING, signers);
        if (absYesCount < nAbsVoteReq) continue;
        approved.emplace_back(absYesCount, govobj);
    }

    // Sort approved proposals by absolute Yes votes descending
    std::sort(approved.begin(), approved.end(), [](const auto& lhs, const auto& rhs) {
        return lhs.first == rhs.first ? UintToArith256(lhs.second->GetHash()) > UintToArith256(rhs.second->GetHash())
                                      : lhs.first > rhs.first;
    });

    ret.reserve(approved.size());
    for (auto& [_, govobj] : approved) {
        ret.emplace_back(std::move(govobj));
    }
    return ret;
}
