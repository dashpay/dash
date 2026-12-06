// Copyright (c) 2024-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <governance/net_governance.h>

#include <bls/bls24_enabled.h>
#include <chainparams.h>
#include <common/bloom.h>
#include <evo/deterministicmns.h>
#include <governance/governance.h>
#include <governance/object.h>
#include <logging.h>
#include <masternode/sync.h>
#include <net.h>
#include <netfulfilledman.h>
#include <netmessagemaker.h>
#include <scheduler.h>
#include <streams.h>

#include <vector>

class CConnman;

namespace {
bool IsEmptyBloomFilter(const CBloomFilter& filter)
{
    // CBloomFilter does not expose its backing bytes. Governance uses an empty
    // filter as an object-fetch signal, so inspect the serialized vector field.
    DataStream serialized_filter{};
    serialized_filter << filter;

    std::vector<unsigned char> filter_data;
    serialized_filter >> filter_data;
    return filter_data.empty();
}
} // namespace

void NetGovernance::Schedule(CScheduler& scheduler)
{
    // Code below is meant to be running only if governance validation is enabled
    //
    if (!m_gov_manager.IsValid()) return;
    scheduler.scheduleEvery(
        [this]() -> void {
            if (!m_node_sync.IsSynced()) return;

            // Request governance objects for orphan votes
            auto vecOrphanHashes = m_gov_manager.GetOrphanVoteObjectHashes();
            if (!vecOrphanHashes.empty()) {
                LogPrint(BCLog::GOBJECT, "NetGovernance::Schedule -- requesting %d orphan objects\n",
                         vecOrphanHashes.size());
                const CConnman::NodesSnapshot snap{m_connman, CConnman::FullyConnectedOnly};
                for (const uint256& nHash : vecOrphanHashes) {
                    for (CNode* pnode : snap.Nodes()) {
                        if (!pnode->CanRelay()) continue;
                        CBloomFilter filter; // Empty filter - we want the object, not votes
                        m_connman.PushMessage(pnode, NetMsg::Make(NetMsgType::MNGOVERNANCESYNC, nHash, filter));
                    }
                }
            }

            // CHECK AND REMOVE - REPROCESS GOVERNANCE OBJECTS
            m_gov_manager.CheckAndRemove();
        },
        std::chrono::minutes{5});

    scheduler.scheduleEvery(
        [this]() -> void {
            auto relay_invs = m_gov_manager.FetchRelayInventory();
            for (const auto& inv : relay_invs) {
                m_peer_manager->PeerRelayInv(inv);
            }
        },
        // Tests need tighter timings to avoid timeouts, use more relaxed pacing otherwise
        Params().IsMockableChain() ? std::chrono::seconds{1} : std::chrono::seconds{5});
}

void NetGovernance::ProcessMessage(CNode& peer, const std::string& msg_type, DataStream& vRecv)
{
    if (!m_gov_manager.IsValid()) return;
    // Until proposal collateral can be looked up, valid proposals would look invalid and their senders get punished
    if (m_gov_manager.IsCollateralSourceBehind()) return;
    if (!m_node_sync.IsBlockchainSynced()) return;

    // ANOTHER USER IS ASKING US TO HELP THEM SYNC GOVERNANCE OBJECT DATA
    if (msg_type == NetMsgType::MNGOVERNANCESYNC) {
        // Ignore such requests until we are fully synced.
        // We could start processing this after masternode list is synced
        // but this is a heavy one so it's better to finish sync first.
        if (!m_node_sync.IsSynced()) return;

        uint256 nProp;
        vRecv >> nProp;

        CBloomFilter filter;
        try {
            vRecv >> filter;
        } catch (const std::ios_base::failure& e) {
            // An oversized filter now throws pre-allocation; punish here instead of the outer catch.
            m_peer_manager->PeerMisbehaving(peer.GetId(), 100, strprintf("misformatted govsync bloom filter. peer=%d error=%s", peer.GetId(), e.what()));
            return;
        }

        // The per-object vote-sync path tests this peer-supplied filter against every
        // cached vote (CBloomFilter::contains() loops nHashFuncs times). An unbounded
        // nHashFuncs would force billions of MurmurHash3 evaluations per vote while the
        // message-processing mutex is held. Enforce the same bound filterload uses.
        if (!filter.IsWithinSizeConstraints()) {
            m_peer_manager->PeerMisbehaving(peer.GetId(), 100);
            return;
        }

        LogPrint(BCLog::GOBJECT, "MNGOVERNANCESYNC -- syncing governance objects to our peer %s\n", peer.GetLogString());
        const bool full_sync{nProp == uint256()};
        const bool object_fetch{!full_sync && IsEmptyBloomFilter(filter)};
        // Nonzero govsync with an empty filter is used to retry missing-object
        // fetches for orphan votes. Only full sync and actual known-object vote
        // sync are fulfilled-request limited.
        const bool track_request{full_sync || (!object_fetch && m_gov_manager.HaveSyncableObjectForHash(nProp))};
        const std::string fulfilled_request{full_sync ?
                                                NetMsgType::MNGOVERNANCESYNC :
                                                strprintf("%s-votes-%s", NetMsgType::MNGOVERNANCESYNC,
                                                          nProp.ToString())};
        assert(m_netfulfilledman.IsValid());
        if (track_request && m_netfulfilledman.HasFulfilledRequest(peer.addr, fulfilled_request)) {
            // Asking for the same governance data multiple times in a short period of time is no good
            LogPrint(BCLog::GOBJECT, "MNGOVERNANCESYNC -- peer already asked me for %s\n",
                     full_sync ? "the list" : strprintf("votes for %s", nProp.ToString()));
            m_peer_manager->PeerMisbehaving(peer.GetId(), 20);
            return;
        }
        if (track_request) {
            m_netfulfilledman.AddFulfilledRequest(peer.addr, fulfilled_request);
        }

        if (object_fetch) {
            if (m_gov_manager.HaveObjectForFetch(nProp)) {
                m_connman.PushMessage(&peer, NetMsg::Make(NetMsgType::INV,
                                                           std::vector<CInv>{CInv{MSG_GOVERNANCE_OBJECT, nProp}}));
            }
            return;
        }

        if (full_sync) {
            // Full sync of all governance objects
            auto invs = m_gov_manager.GetSyncableObjectInvs();
            LogPrint(BCLog::GOBJECT, "MNGOVERNANCESYNC -- syncing %d objects to peer=%d\n", invs.size(), peer.GetId());

            m_connman.PushMessage(&peer, NetMsg::Make(NetMsgType::SYNCSTATUSCOUNT, MASTERNODE_SYNC_GOVOBJ,
                                                       static_cast<int>(invs.size())));
            for (const auto& inv : invs) {
                m_peer_manager->PeerPushInventory(peer.GetId(), inv);
            }
        } else {
            // Sync votes for a specific governance object
            auto invs = m_gov_manager.GetSyncableVoteInvs(nProp, filter);
            LogPrint(BCLog::GOBJECT, "MNGOVERNANCESYNC -- syncing %d votes for %s to peer=%d\n", invs.size(),
                     nProp.ToString(), peer.GetId());

            m_connman.PushMessage(&peer, NetMsg::Make(NetMsgType::SYNCSTATUSCOUNT, MASTERNODE_SYNC_GOVOBJ_VOTE,
                                                       static_cast<int>(invs.size())));
            for (const auto& inv : invs) {
                m_peer_manager->PeerPushInventory(peer.GetId(), inv);
            }
        }
    }
    // A NEW GOVERNANCE OBJECT HAS ARRIVED
    else if (msg_type == NetMsgType::MNGOVERNANCEOBJECT) {
        // MAKE SURE WE HAVE A VALID REFERENCE TO THE TIP BEFORE CONTINUING
        CGovernanceObject govobj;
        // A signature of both operator keys is read on a chain that can have lattice keys, and is
        // the malformed object it always was on one that cannot
        vRecv >> (m_gov_manager.CanHaveLatticeSignatures() ? GOVERNANCE_NETWORK_LATTICE : GOVERNANCE_NETWORK)(govobj);
        if (govobj.GetSignatureSize() > Governance::Object::MAX_SIGNATURE_SIZE && !m_gov_manager.AcceptsLatticeSignatures()) {
            // Ahead of its time: nodes do not agree to the block about when the deployment is
            // active, and the peer may be one block further
            return;
        }

        uint256 nHash = govobj.GetHash();

        std::string strHash = nHash.ToString();

        LogPrint(BCLog::GOBJECT, "MNGOVERNANCEOBJECT -- Received object: %s\n", strHash);

        // Only accept an object if this peer announced it or we requested it from this peer. The
        // net-layer per-peer request tracker is the authorization source (already bounded), so no
        // separate governance-side request cache is needed. Consume only after the sync gate, so a
        // message dropped while not synced does not burn the authorization for a later retransmit.
        const bool announced_or_requested = WITH_LOCK(
            ::cs_main, return m_peer_manager->PeerConsumeObjectRequest(peer.GetId(), CInv{MSG_GOVERNANCE_OBJECT, nHash}));
        if (!announced_or_requested) {
            LogPrint(BCLog::GOBJECT, "MNGOVERNANCEOBJECT -- Received unrequested object: %s\n", strHash);
            return;
        }

        // An object that a masternode signed with a key on BLS24-509 (a trigger) costs a verification of that
        // curve to refuse, fifteen times one of BLS12-381, and the score lets a peer send five
        const size_t object_sig_size{govobj.Object().vchSig.size()};
        const bool bls24_object{bls24::Enabled() &&
                                (object_sig_size == CGovernanceVote::BLS24_SIG_SIZE ||
                                 object_sig_size == CGovernanceVote::LATTICE_BLS24_OPERATOR_SIG_SIZE) &&
                                m_gov_manager.IsBls24Active()};
        if (bls24_object && m_peer_manager->PeerDiscreditedBls24(peer.GetId())) {
            // One such object of this peer was refused; the others are learnt from another
            return;
        }

        if (WITH_LOCK(::cs_main, return m_gov_manager.ProcessObject(peer.GetLogString(), nHash, govobj))) {
            WITH_LOCK(::cs_main, m_peer_manager->PeerForgetObjectRequest(CInv{MSG_GOVERNANCE_OBJECT, nHash}));
        } else {
            // apply node's ban score, except where the object was refused only because its masternode has no key
            // that signs for its operator: its sender may be a block behind
            if (!govobj.HasNoOperatorKey()) m_peer_manager->PeerMisbehaving(peer.GetId(), 20);
            // Only where a verification on the curve was paid for: an object that is refused for anything else
            // (a masternode this node does not know yet, a rate, its data) says nothing that the next one would cost
            if (bls24_object && govobj.SignatureRefused()) m_peer_manager->PeerDiscreditBls24(peer.GetId());
        }
    }

    // A NEW GOVERNANCE OBJECT VOTE HAS ARRIVED
    else if (msg_type == NetMsgType::MNGOVERNANCEOBJECTVOTE) {
        CGovernanceVote vote;
        // Catch malformed/truncated votes locally so the wire-cap rejection
        // in CGovernanceVote scores the peer instead of falling through to
        // the outer log-only handler.
        try {
            vRecv >> (m_gov_manager.CanHaveLatticeSignatures() ? GOVERNANCE_NETWORK_LATTICE : GOVERNANCE_NETWORK)(vote);
        } catch (const std::ios_base::failure&) {
            m_peer_manager->PeerMisbehaving(peer.GetId(), 100, "malformed governance vote");
            return;
        }
        if (vote.GetSignatureSize() > CGovernanceVote::BLS_SIG_SIZE && !m_gov_manager.AcceptsLatticeSignatures()) {
            // Ahead of its time on a chain that will have lattice keys: nodes do not agree to
            // the block about when that is, and the peer may be one block further
            return;
        }
        if ((vote.GetSignatureSize() == CGovernanceVote::BLS24_SIG_SIZE ||
             vote.GetSignatureSize() == CGovernanceVote::LATTICE_BLS24_OPERATOR_SIG_SIZE) &&
            !m_gov_manager.IsBls24Active()) {
            // A signature of this size is one of an operator key on BLS24-509. Until the deployment is active it is
            // the malformed vote it is without the curve.
            m_peer_manager->PeerMisbehaving(peer.GetId(), 100, "malformed governance vote");
            return;
        }

        uint256 nHash = vote.GetHash();

        // Ignore such messages until masternode list is synced
        if (!m_node_sync.IsBlockchainSynced()) {
            LogPrint(BCLog::GOBJECT, "MNGOVERNANCEOBJECTVOTE -- masternode list not synced\n");
            return;
        }

        const auto tip_mn_list = m_gov_manager.GetMNManager().GetListAtChainTip();
        LogPrint(BCLog::GOBJECT, "MNGOVERNANCEOBJECTVOTE -- Received vote: %s\n", vote.ToString(tip_mn_list));

        std::string strHash = nHash.ToString();

        // Only accept a vote if this peer announced it or we requested it from this peer. Consume
        // after the sync gate (see MNGOVERNANCEOBJECT above) so a vote dropped while not synced does
        // not burn the authorization for a later retransmit.
        const bool announced_or_requested = WITH_LOCK(
            ::cs_main,
            return m_peer_manager->PeerConsumeObjectRequest(peer.GetId(), CInv{MSG_GOVERNANCE_OBJECT_VOTE, nHash}));
        if (!announced_or_requested) {
            LogPrint(BCLog::GOBJECT,
                     "MNGOVERNANCEOBJECTVOTE -- Received unrequested vote object: %s, hash: %s, peer = %d\n",
                     vote.ToString(tip_mn_list), strHash, peer.GetId());
            return;
        }

        const bool bls24_vote{vote.GetSignatureSize() == CGovernanceVote::BLS24_SIG_SIZE};
        if (bls24_vote && m_peer_manager->PeerDiscreditedBls24(peer.GetId())) {
            // One vote with an invalid signature on BLS24-509 was checked for this peer; the others are learnt from another
            return;
        }

        CGovernanceException exception;
        uint256 hashToRequest;
        if (m_gov_manager.ProcessVote(vote, exception, hashToRequest)) {
            LogPrint(BCLog::GOBJECT, "MNGOVERNANCEOBJECTVOTE -- %s new\n", strHash);
            WITH_LOCK(::cs_main, m_peer_manager->PeerForgetObjectRequest(CInv{MSG_GOVERNANCE_OBJECT_VOTE, nHash}));
            m_node_sync.BumpAssetLastTime("MNGOVERNANCEOBJECTVOTE");

            if (!m_node_sync.IsSynced()) {
                LogPrint(BCLog::GOBJECT, "%s -- won't relay until fully synced\n", __func__);
                return;
            }
            auto dmn = tip_mn_list.GetMNByCollateral(vote.GetMasternodeOutpoint());
            if (!dmn) {
                return;
            }
            m_gov_manager.RelayVote(vote);
            // TODO: figure out why immediate sending of inventory doesn't work here!
            // m_peer_manager->PeerRelayInv(CInv{MSG_GOVERNANCE_OBJECT_VOTE, nHash});
        } else {
            LogPrint(BCLog::GOBJECT, "MNGOVERNANCEOBJECTVOTE -- Rejected vote, error = %s\n", exception.what());
            if (hashToRequest != uint256()) {
                // Orphan vote - request the missing governance object
                CBloomFilter filter; // Empty filter - we just want the object, not votes
                m_connman.PushMessage(&peer, NetMsg::Make(NetMsgType::MNGOVERNANCESYNC, hashToRequest, filter));
            }
            if ((exception.GetNodePenalty() != 0) && m_node_sync.IsSynced()) {
                m_peer_manager->PeerMisbehaving(peer.GetId(), exception.GetNodePenalty());
                // Only where the signature was verified and refused: a vote of a masternode that this node does
                // not know yet, or with a signal it does not take, cost no verification, and an honest peer relays one
                const auto voter{tip_mn_list.GetMNByCollateral(vote.GetMasternodeOutpoint())};
                const CBLSPublicKey* const operator_key{
                    voter != nullptr ? voter->pdmnState->OperatorSigningKey(m_gov_manager.OperatorKeyRulesAtTip()) : nullptr};
                if (bls24_vote && operator_key != nullptr &&
                    vote.GetMemoisedVerdict(*operator_key) == std::optional<bool>{false}) {
                    m_peer_manager->PeerDiscreditBls24(peer.GetId());
                }
            }
        }
    }
}

bool NetGovernance::AlreadyHave(const CInv& inv)
{
    if (inv.type != MSG_GOVERNANCE_OBJECT && inv.type != MSG_GOVERNANCE_OBJECT_VOTE) {
        return false;
    }
    // When governance isn't loaded (e.g. -disablegovernance) or can't check collateral yet, claim we
    // already have the item so we don't fetch or track it in the net-layer request tracker.
    if (!m_gov_manager.IsValid() || m_gov_manager.IsCollateralSourceBehind()) return true;
    return !m_gov_manager.ConfirmInventoryRequest(inv);
}

bool NetGovernance::DeferAnnouncement(const CInv& inv)
{
    if (inv.type != MSG_GOVERNANCE_OBJECT && inv.type != MSG_GOVERNANCE_OBJECT_VOTE) {
        return false;
    }
    // Hold exactly the announcements ProcessMessage() would drop the objects of
    return m_gov_manager.IsValid() && (m_gov_manager.IsCollateralSourceBehind() || !m_node_sync.IsBlockchainSynced());
}

bool NetGovernance::ProcessGetData(CNode& pfrom, const CInv& inv)
{
    if (inv.type == MSG_GOVERNANCE_OBJECT) {
        if (!m_gov_manager.HaveObjectForHash(inv.hash)) return false;
        DataStream ss{};
        ss.reserve(1000);
        if (!m_gov_manager.SerializeObjectForHash(inv.hash, ss)) return false;
        m_connman.PushMessage(&pfrom, NetMsg::Make(NetMsgType::MNGOVERNANCEOBJECT, Span{ss}));
        return true;
    }
    if (inv.type == MSG_GOVERNANCE_OBJECT_VOTE) {
        if (!m_gov_manager.HaveVoteForHash(inv.hash)) return false;
        DataStream ss{};
        ss.reserve(1000);
        if (!m_gov_manager.SerializeVoteForHash(inv.hash, ss)) return false;
        m_connman.PushMessage(&pfrom, NetMsg::Make(NetMsgType::MNGOVERNANCEOBJECTVOTE, Span{ss}));
        return true;
    }
    return false;
}
