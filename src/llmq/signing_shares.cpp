// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/signing_shares.h>

#include <active/masternode.h>
#include <chainparams.h>
#include <evo/deterministicmns.h>
#include <llmq/commitment.h>
#include <llmq/quorums.h>
#include <llmq/quorumsman.h>
#include <llmq/signhash.h>
#include <llmq/signing.h>
#include <llmq/utils.h>
#include <netmessagemaker.h>
#include <util/helpers.h>
#include <util/std23.h>
#include <util/time.h>
#include <validation.h>

#include <bls/bls.h>
#include <bls/scheme.h>
#include <cxxtimer.hpp>
#include <evo/types.h>
#include <hash.h>
#include <llmq/params.h>
#include <llmq/types.h>
#include <logging.h>
#include <net.h>
#include <protocol.h>
#include <random.h>
#include <saltedhasher.h>
#include <span.h>
#include <sync.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/threadinterrupt.h>

#include <algorithm>
#include <cmath>
#include <compare>
#include <initializer_list>
#include <map>
#include <ranges>
#include <tuple>
#include <unordered_set>
#include <variant>

class CChain;

namespace llmq
{
namespace {
constexpr size_t MAX_SESSIONS_PER_PEER_FACTOR{4};
constexpr size_t MIN_SESSIONS_PER_PEER{100};

// Incoming QSIGSHARE/QBSIGSHARES traffic is cheap to admit but drains only at BLS verification
// speed, so unverified shares are bounded and over-cap shares dropped without misbehaviour scoring.
constexpr size_t MAX_PENDING_SIG_SHARES_PER_NODE{1000};
constexpr size_t MAX_PENDING_SIG_SHARES_TOTAL{10000};

// A share below the threshold of an all-members-connected quorum is neither relayed nor of any other use, so a
// member's own share is not verified until its session has enough of them: the recovered signature is verified
// instead. A share that waited this long is verified after all, so that a bad one still gets its sender banned.
constexpr auto MAX_SIG_SHARE_DEFERRAL{1s};
// The shares of a recovery that is queued or running are outside the caps above. Past this many, a session keeps
// its shares deferred, and so within the caps, until a later share finds room or they are verified one by one.
constexpr size_t MAX_OPTIMISTIC_RECOVERIES_IN_FLIGHT{64};

size_t GetMaxSessionsForPeer(const Consensus::LLMQParams& params)
{
    return std::max<size_t>(static_cast<size_t>(params.size) * MAX_SESSIONS_PER_PEER_FACTOR, MIN_SESSIONS_PER_PEER);
}
} // namespace

void CSigShare::UpdateKey()
{
    key.first = this->buildSignHash().Get();
    key.second = quorumMember;
}

void PushSigShareToBatchVerifier(SigShareBatchVerifier& batchVerifier, NodeId from, const CSigShare& sigShare,
                                 const CBLSSignature& sig, const CBLSPublicKey& pubKeyShare)
{
    batchVerifier.PushMessage(from, {from, sigShare.GetKey()}, sigShare.GetSignHash(), sig, pubKeyShare);
}

std::string CSigSesAnn::ToString() const
{
    return strprintf("sessionId=%d, llmqType=%d, quorumHash=%s, id=%s, msgHash=%s",
                     sessionId, std23::to_underlying(getLlmqType()), getQuorumHash().ToString(), getId().ToString(), getMsgHash().ToString());
}

void CSigSharesInv::Merge(const CSigSharesInv& inv2)
{
    for (const auto i : util::irange(inv.size())) {
        if (inv2.inv[i]) {
            inv[i] = inv2.inv[i];
        }
    }
}

size_t CSigSharesInv::CountSet() const
{
    return static_cast<size_t>(std::count(inv.begin(), inv.end(), true));
}

std::string CSigSharesInv::ToString() const
{
    std::string str = "(";
    bool first = true;
    for (const auto i : util::irange(inv.size())) {
        if (!inv[i]) {
            continue;
        }

        if (!first) {
            str += ",";
        }
        first = false;
        str += strprintf("%d", i);
    }
    str += ")";
    return str;
}

void CSigSharesInv::Init(size_t size)
{
    inv.resize(size, false);
}

void CSigSharesInv::Set(uint16_t quorumMember, bool v)
{
    assert(quorumMember < inv.size());
    inv[quorumMember] = v;
}

void CSigSharesInv::SetAll(bool v)
{
    std::fill(inv.begin(), inv.end(), v);
}

std::string CBatchedSigShares::ToInvString() const
{
    CSigSharesInv inv;
    // we use 400 here no matter what the real size is. We don't really care about that size as we just want to call ToString()
    inv.Init(400);
    for (const auto& sigShare : sigShares) {
        inv.inv[sigShare.first] = true;
    }
    return inv.ToString();
}

static void InitSession(CSigSharesNodeState::Session& s, const llmq::SignHash& signHash, const CSigBase& from)
{
    const auto& llmq_params_opt = Params().GetLLMQ(from.getLlmqType());
    assert(llmq_params_opt.has_value());
    const auto& llmq_params = llmq_params_opt.value();

    s.llmqType = from.getLlmqType();
    s.quorumHash = from.getQuorumHash();
    s.id = from.getId();
    s.msgHash = from.getMsgHash();
    s.signHash = signHash;
    s.announced.Init(static_cast<size_t>(llmq_params.size));
    s.requested.Init(static_cast<size_t>(llmq_params.size));
    s.knows.Init(static_cast<size_t>(llmq_params.size));
}

CSigSharesNodeState::Session& CSigSharesNodeState::GetOrCreateSessionFromShare(const llmq::CSigShare& sigShare)
{
    auto& s = sessions[sigShare.GetSignHash()];
    if (s.announced.inv.empty()) {
        InitSession(s, sigShare.buildSignHash(), sigShare);
    }
    return s;
}

CSigSharesNodeState::Session& CSigSharesNodeState::GetOrCreateSessionFromAnn(const llmq::CSigSesAnn& ann)
{
    auto signHash = ann.buildSignHash();
    auto& s = sessions[signHash.Get()];
    if (s.announced.inv.empty()) {
        InitSession(s, signHash, ann);
    }
    s.receivedAnnouncement = true;
    return s;
}

bool CSigSharesNodeState::CanCreateSessionFromAnn(const llmq::CSigSesAnn& ann, size_t maxSessions) const
{
    return sessions.count(ann.buildSignHash().Get()) != 0 || GetAnnouncementSessionCount(ann.getLlmqType()) < maxSessions;
}

size_t CSigSharesNodeState::GetSessionCount() const
{
    return sessions.size();
}

size_t CSigSharesNodeState::GetSessionCount(Consensus::LLMQType llmqType) const
{
    return std::ranges::count_if(sessions, [&](const auto& kv) { return kv.second.llmqType == llmqType; });
}

size_t CSigSharesNodeState::GetAnnouncementSessionCount(Consensus::LLMQType llmqType) const
{
    return std::ranges::count_if(sessions, [&](const auto& kv) {
        return kv.second.receivedAnnouncement && kv.second.llmqType == llmqType;
    });
}

CSigSharesNodeState::Session* CSigSharesNodeState::GetSessionBySignHash(const uint256& signHash)
{
    auto it = sessions.find(signHash);
    if (it == sessions.end()) {
        return nullptr;
    }
    return &it->second;
}

CSigSharesNodeState::Session* CSigSharesNodeState::GetSessionByRecvId(uint32_t sessionId)
{
    auto it = sessionByRecvId.find(sessionId);
    if (it == sessionByRecvId.end()) {
        return nullptr;
    }
    return it->second;
}

bool CSigSharesNodeState::GetSessionInfoByRecvId(uint32_t sessionId, SessionInfo& retInfo)
{
    const auto* s = GetSessionByRecvId(sessionId);
    if (s == nullptr) {
        return false;
    }
    retInfo.llmqType = s->llmqType;
    retInfo.quorumHash = s->quorumHash;
    retInfo.id = s->id;
    retInfo.msgHash = s->msgHash;
    retInfo.signHash = s->signHash;
    retInfo.quorum = s->quorum;

    return true;
}

void CSigSharesNodeState::RemoveSession(const uint256& signHash)
{
    if (const auto it = sessions.find(signHash); it != sessions.end()) {
        sessionByRecvId.erase(it->second.recvSessionId);
        sessions.erase(it);
    }
    requestedSigShares.EraseAllForSignHash(signHash);
    pendingIncomingSigShares.EraseAllForSignHash(signHash);
    deferredSigShares.EraseAllForSignHash(signHash);
}

static void ReleaseRequestForDroppedSigShare(SigShareMap<std::pair<NodeId, int64_t>>& sigSharesRequested, NodeId nodeId,
                                             CSigSharesNodeState& nodeState, const SigShareKey& key)
{
    // A banned node's requests were released when it was banned or have timed out, and it is never asked again.
    if (nodeState.banned) {
        return;
    }
    const auto* requested = sigSharesRequested.Get(key);
    if (requested == nullptr || requested->first != nodeId || nodeState.pendingIncomingSigShares.Has(key)) {
        return;
    }
    // We asked this node for the share but had no room for it. Make it requestable again, from this node too,
    // instead of waiting for the request to time out and for another node to have announced it.
    sigSharesRequested.Erase(key);
    if (auto* session = nodeState.GetSessionBySignHash(key.first)) {
        session->announced.Set(key.second, true);
    }
}

//////////////////////

CSigSharesManager::CSigSharesManager(CConnman& connman, const ChainstateManager& chainman, CSigningManager& _sigman,
                                     const CActiveMasternodeManager& mn_activeman, const CQuorumManager& _qman,
                                     const CSporkManager& sporkman) :
    m_connman{connman},
    m_chainman{chainman},
    sigman{_sigman},
    m_mn_activeman{mn_activeman},
    qman{_qman},
    m_sporkman{sporkman}
{
}

CSigSharesManager::~CSigSharesManager() = default;

void CSigSharesManager::RegisterRecoveryInterface()
{
    sigman.RegisterRecoveredSigsListener(this);
}

void CSigSharesManager::UnregisterRecoveryInterface()
{
    sigman.UnregisterRecoveredSigsListener(this);
}

bool CSigSharesManager::ProcessMessageSigSesAnn(const CNode& pfrom, const CSigSesAnn& ann)
{
    auto llmqType = ann.getLlmqType();
    const auto [llmq_params_opt, inactive] = m_chainman.GetLLMQAtTip(llmqType);
    if (inactive) {
        LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- llmqType[%d] not enabled at the tip, node=%d\n", __func__,
                 std23::to_underlying(llmqType), pfrom.GetId());
        return true;
    }
    if (!llmq_params_opt.has_value()) {
        return false;
    }
    if (ann.getSessionId() == UNINITIALIZED_SESSION_ID || ann.getQuorumHash().IsNull() || ann.getId().IsNull() || ann.getMsgHash().IsNull()) {
        return false;
    }

    LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- ann={%s}, node=%d\n", __func__, ann.ToString(), pfrom.GetId());

    if (!IsQuorumActive(llmqType, qman, ann.getQuorumHash())) {
        return true;
    }

    auto quorum = qman.GetQuorum(llmqType, ann.getQuorumHash());
    if (!quorum) {
        // TODO should we ban here?
        LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- quorum %s not found, node=%d\n", __func__,
                  ann.getQuorumHash().ToString(), pfrom.GetId());
        return true; // let's still try other announcements from the same message
    }

    LOCK(cs);
    auto& nodeState = nodeStates[pfrom.GetId()];
    const size_t maxSessions = GetMaxSessionsForPeer(*llmq_params_opt);
    if (!nodeState.CanCreateSessionFromAnn(ann, maxSessions)) {
        LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- too many sessions. cnt=%d, max=%d, llmqType=%d, node=%d\n",
                 __func__, nodeState.GetAnnouncementSessionCount(llmqType), maxSessions, static_cast<int>(llmqType), pfrom.GetId());
        return true;
    }
    const uint256 signHash = ann.buildSignHash().Get();
    auto& session = nodeState.GetOrCreateSessionFromAnn(ann);
    m_session_table.OnAnnounced(signHash, GetTime<std::chrono::seconds>().count());
    nodeState.sessionByRecvId.erase(session.recvSessionId);
    nodeState.sessionByRecvId.erase(ann.getSessionId());
    session.recvSessionId = ann.getSessionId();
    session.quorum = quorum;
    nodeState.sessionByRecvId.try_emplace(ann.getSessionId(), &session);

    return true;
}

static bool VerifySigSharesInv(Consensus::LLMQType llmqType, const CSigSharesInv& inv)
{
    const auto& llmq_params_opt = Params().GetLLMQ(llmqType);
    return llmq_params_opt.has_value() && (inv.inv.size() == static_cast<size_t>(llmq_params_opt->size));
}

bool CSigSharesManager::ProcessMessageSigShares(const CNode& pfrom, const CSigSharesInv& inv, const std::string& msg_type)
{
    CSigSharesNodeState::SessionInfo sessionInfo;
    if (!GetSessionInfoByRecvId(pfrom.GetId(), inv.sessionId, sessionInfo)) {
        return true;
    }

    if (!VerifySigSharesInv(sessionInfo.llmqType, inv)) {
        return false;
    }

    // TODO for PoSe, we should consider propagating shares even if we already have a recovered sig
    if (sigman.HasRecoveredSigForSession(sessionInfo.signHash.Get())) {
        return true;
    }

    LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- signHash=%s, inv={%s}, node=%d\n", __func__,
            sessionInfo.signHash.ToString(), inv.ToString(), pfrom.GetId());

    if (msg_type == NetMsgType::QSIGSHARESINV && !sessionInfo.quorum->HasVerificationVector()) {
        // TODO we should allow to ask other nodes for the quorum vvec if we missed it in the DKG
        LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- we don't have the quorum vvec for %s, not requesting sig shares. node=%d\n", __func__,
                  sessionInfo.quorumHash.ToString(), pfrom.GetId());
        return true;
    }

    LOCK(cs);
    auto& nodeState = nodeStates[pfrom.GetId()];
    auto* session = nodeState.GetSessionByRecvId(inv.sessionId);
    if (session == nullptr) {
        return true;
    }
    if (msg_type == NetMsgType::QSIGSHARESINV) {
        session->announced.Merge(inv);
    } else { // msg_type == NetMsgType::QGETSIGSHARES
        session->requested.Merge(inv);
    }

    session->knows.Merge(inv);
    return true;
}

// Failure is not issue, we should not ban node
static bool PreVerifySigShareQuorum(const CActiveMasternodeManager& mn_activeman, const CQuorumManager& quorum_manager,
                                    const CQuorumCPtr& quorum, Consensus::LLMQType llmqType)
{
    if (!IsQuorumActive(llmqType, quorum_manager, quorum->qc->quorumHash)) {
        // quorum is too old
        return false;
    }
    if (!quorum->IsMember(mn_activeman.GetProTxHash())) {
        // we're not a member so we can't verify it (we actually shouldn't have received it)
        return false;
    }
    if (!quorum->HasVerificationVector()) {
        // TODO we should allow to ask other nodes for the quorum vvec if we missed it in the DKG
        LogPrint(BCLog::LLMQ_SIGS, "%s -- we don't have the quorum vvec for %s, no verification possible.\n", __func__,
                 quorum->qc->quorumHash.ToString());
        return false;
    }
    return true;
}

// Ban node if PreVerifyBatchedSigShares failed
bool PreVerifyBatchedSigShares(const CSigSharesNodeState::SessionInfo& session, const CBatchedSigShares& batchedSigShares)
{
    std::unordered_set<uint16_t> dupMembers;

    for (const auto& [quorumMember, _] : batchedSigShares.sigShares) {
        if (!dupMembers.emplace(quorumMember).second) {
            return false;
        }

        if (quorumMember >= session.quorum->members.size()) {
            LogPrint(BCLog::LLMQ_SIGS, "%s -- quorumMember out of bounds\n", __func__);
            return false;
        }
        if (!session.quorum->qc->validMembers[quorumMember]) {
            LogPrint(BCLog::LLMQ_SIGS, "%s -- quorumMember not valid\n", __func__);
            return false;
        }
    }
    return true;
}

bool CSigSharesManager::ProcessMessageBatchedSigShares(const CNode& pfrom, const CBatchedSigShares& batchedSigShares)
{
    CSigSharesNodeState::SessionInfo sessionInfo;
    if (!GetSessionInfoByRecvId(pfrom.GetId(), batchedSigShares.sessionId, sessionInfo)) {
        return true;
    }

    if (batchedSigShares.curve != Consensus::LLMQCurve(sessionInfo.llmqType)) {
        LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- batch in the message of the other curve, node=%d\n",
                 __func__, pfrom.GetId());
        return false; // ban node
    }

    if (!PreVerifySigShareQuorum(m_mn_activeman, qman, sessionInfo.quorum, sessionInfo.llmqType)) {
        return true;
    }

    if (!PreVerifyBatchedSigShares(sessionInfo, batchedSigShares)) {
        return false; // ban node
    }

    std::vector<CSigShare> sigSharesToProcess;
    sigSharesToProcess.reserve(batchedSigShares.sigShares.size());

    {
        LOCK(cs);
        auto& nodeState = nodeStates[pfrom.GetId()];

        for (const auto& sigSharetmp : batchedSigShares.sigShares) {
            CSigShare sigShare = RebuildSigShare(sessionInfo, sigSharetmp);
            nodeState.requestedSigShares.Erase(sigShare.GetKey());

            // TODO track invalid sig shares received for PoSe?
            // It's important to only skip seen *valid* sig shares here. If a node sends us a
            // batch of mostly valid sig shares with a single invalid one and thus batched
            // verification fails, we'd skip the valid ones in the future if received from other nodes
            if (sigShares.Has(sigShare.GetKey())) {
                continue;
            }

            // TODO for PoSe, we should consider propagating shares even if we already have a recovered sig
            if (sigman.HasRecoveredSigForSigning(sigShare.getLlmqType(), sigShare.getId(), sigShare.getMsgHash())) {
                continue;
            }

            sigSharesToProcess.emplace_back(sigShare);
        }
    }

    LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- signHash=%s, shares=%d, new=%d, inv={%s}, node=%d\n", __func__,
             sessionInfo.signHash.ToString(), batchedSigShares.sigShares.size(), sigSharesToProcess.size(), batchedSigShares.ToInvString(), pfrom.GetId());

    if (sigSharesToProcess.empty()) {
        return true;
    }

    LOCK(cs);
    auto& nodeState = nodeStates[pfrom.GetId()];
    for (const auto& s : sigSharesToProcess) {
        if (!TryAddPendingIncomingSigShare(pfrom.GetId(), nodeState, s)) {
            ReleaseRequestForDroppedSigShare(sigSharesRequested, pfrom.GetId(), nodeState, s.GetKey());
        }
    }
    return true;
}

bool CSigSharesManager::ProcessMessageSigShare(const CNode& pfrom, const CSigShare& sigShare)
{
    const NodeId fromId{pfrom.GetId()};
    if (!IsQuorumActive(sigShare.getLlmqType(), qman, sigShare.getQuorumHash())) {
        return true;
    }

    auto quorum = qman.GetQuorum(sigShare.getLlmqType(), sigShare.getQuorumHash());
    if (!quorum) {
        return true;
    }
    if (!PreVerifySigShareQuorum(m_mn_activeman, qman, quorum, sigShare.getLlmqType())) {
        return true;
    }

    if (sigShare.getQuorumMember() >= quorum->members.size()) {
        LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- quorumMember out of bounds\n", __func__);
        return false;
    }
    if (!quorum->qc->validMembers[sigShare.getQuorumMember()]) {
        LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- quorumMember not valid\n", __func__);
        return false;
    }

    const auto signHash = sigShare.GetSignHash();
    const bool alreadyRecovered = sigman.HasRecoveredSigForSigning(sigShare.getLlmqType(), sigShare.getId(),
                                                                   sigShare.getMsgHash()) ||
                                  sigman.HasRecoveredSigForSession(signHash);
    // Only a member's own share is deferred: any other peer could otherwise hold unverified shares without ever
    // being found out.
    const bool defer = !quorum->params.is_single_member() &&
                       IsAllMembersConnectedEnabled(sigShare.getLlmqType(), m_sporkman) &&
                       quorum->members[sigShare.getQuorumMember()]->proTxHash == pfrom.GetVerifiedProRegTxHash();

    {
        LOCK(cs);

        if (alreadyRecovered) {
            LogPrint(BCLog::LLMQ_SIGS,
                     "CSigSharesManager::%s -- dropping sigShare for recovered session. signHash=%s, id=%s, "
                     "msgHash=%s, member=%d, node=%d\n",
                     __func__, signHash.ToString(), sigShare.getId().ToString(), sigShare.getMsgHash().ToString(),
                     sigShare.getQuorumMember(), fromId);
            return true;
        }

        if (sigShares.Has(sigShare.GetKey())) {
            return true;
        }

        auto& nodeState = nodeStates[fromId];
        if (!defer || m_session_table.StartedOptimisticRecovery(signHash)) {
            TryAddPendingIncomingSigShare(fromId, nodeState, sigShare);
        } else if (!nodeState.banned && HasRoomForIncomingSigShare(fromId, nodeState) &&
                   nodeState.deferredSigShares.Add(sigShare.GetKey(), {sigShare, SteadyClock::now()})) {
            m_maybe_deferred_sig_shares = true;
            MaybeStartOptimisticRecovery(quorum, signHash);
        }
    }

    LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- signHash=%s, id=%s, msgHash=%s, member=%d, node=%d\n", __func__,
             signHash.ToString(), sigShare.getId().ToString(), sigShare.getMsgHash().ToString(), sigShare.getQuorumMember(), fromId);
    return true;
}

bool CSigSharesManager::HasRoomForIncomingSigShare(NodeId nodeId, const CSigSharesNodeState& nodeState) const
{
    AssertLockHeld(cs);

    if (nodeState.pendingIncomingSigShares.Size() + nodeState.deferredSigShares.Size() >= MAX_PENDING_SIG_SHARES_PER_NODE) {
        LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- per-node pending sig shares cap reached (%d), dropping sigShare. node=%d\n",
                 __func__, MAX_PENDING_SIG_SHARES_PER_NODE, nodeId);
        return false;
    }
    size_t total{0};
    for (const auto& [_, ns] : nodeStates) {
        // the size of nodeStates is limited by DEFAULT_MAX_PEER_CONNECTIONS(125) so it should not be performance issue
        // The name of variable is intentionally mentioned in comment to make this code snippet relevant for possible changes in future
        total += ns.pendingIncomingSigShares.Size() + ns.deferredSigShares.Size();
    }
    if (total >= MAX_PENDING_SIG_SHARES_TOTAL) {
        LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- global pending sig shares cap reached (%d), dropping sigShare. node=%d\n",
                 __func__, MAX_PENDING_SIG_SHARES_TOTAL, nodeId);
        return false;
    }
    return true;
}

bool CSigSharesManager::TryAddPendingIncomingSigShare(NodeId nodeId, CSigSharesNodeState& nodeState,
                                                      const CSigShare& sigShare)
{
    AssertLockHeld(cs);

    return !nodeState.banned && HasRoomForIncomingSigShare(nodeId, nodeState) &&
           nodeState.pendingIncomingSigShares.Add(sigShare.GetKey(), sigShare);
}

void CSigSharesManager::VerifyOverdueDeferredSigShares()
{
    AssertLockHeld(cs);

    if (!m_maybe_deferred_sig_shares) return;
    m_maybe_deferred_sig_shares = false;

    const auto now{SteadyClock::now()};
    for (auto& [_, ns] : nodeStates) {
        ns.deferredSigShares.EraseIf([&](const SigShareKey& key, const auto& deferred) {
            if (now - deferred.second < MAX_SIG_SHARE_DEFERRAL) return false;
            ns.pendingIncomingSigShares.Add(key, deferred.first);
            return true;
        });
        m_maybe_deferred_sig_shares |= !ns.deferredSigShares.Empty();
    }
}

void CSigSharesManager::MaybeStartOptimisticRecovery(const CQuorumCPtr& quorum, const uint256& signHash)
{
    AssertLockHeld(cs);

    const size_t threshold{static_cast<size_t>(quorum->params.threshold)};
    const auto* verified{sigShares.GetAllForSignHash(signHash)};
    const size_t num_verified{verified ? verified->size() : 0};
    if (num_verified >= threshold) return;

    std::map<uint16_t, NodeId> unverified;
    for (const auto& [nodeId, ns] : nodeStates) {
        const auto* deferred{ns.deferredSigShares.GetAllForSignHash(signHash)};
        if (!deferred) continue;
        for (const auto& [member, _] : *deferred) {
            if (!verified || !verified->contains(member)) unverified.try_emplace(member, nodeId);
        }
    }
    if (unverified.empty() || num_verified + unverified.size() < threshold) return;
    if (m_optimistic_recoveries_in_flight >= MAX_OPTIMISTIC_RECOVERIES_IN_FLIGHT) return;
    // One attempt per session: a share that is sent again must not start another recovery.
    if (!m_session_table.StartOptimisticRecovery(signHash, GetTime<std::chrono::seconds>().count())) return;
    ++m_optimistic_recoveries_in_flight;

    OptimisticRecovery work{quorum, {}, {}};
    if (verified) {
        for (const auto& [_, sigShare] : *verified) work.verified.emplace_back(sigShare);
    }
    for (const auto& [member, nodeId] : unverified) {
        auto& deferred{nodeStates.at(nodeId).deferredSigShares};
        const SigShareKey key{signHash, member};
        work.unverified.emplace_back(nodeId, deferred.Get(key)->first);
        deferred.Erase(key);
    }
    m_optimistic_recoveries.emplace_back(std::move(work));
    m_optimistic_recoveries_queued = true;
    m_dispatch_wakeup.Notify();
}

bool CSigSharesManager::CollectPendingSigSharesToVerify(
    size_t maxShares, std::unordered_map<NodeId, std::vector<CSigShare>>& retSigShares,
    std::unordered_map<std::pair<Consensus::LLMQType, uint256>, CQuorumCPtr, StaticSaltedHasher>& retQuorums)
{
    bool more_work{false};

    {
        LOCK(cs);
        if (nodeStates.empty()) {
            return false;
        }
        VerifyOverdueDeferredSigShares();

        // Iterate node states in random order and pick one sig share at a time. This ensures no single peer can
        // dominate a batch and that a large flood from one peer cannot poison batch verification (an N-1 valid /
        // 1 invalid batch would fall back to per-share verification and slow the whole pipeline).
        //
        // The batch is bounded by the number of shares actually added (maxShares), not by the count of unique
        // (nodeId, signHash) sessions. Bounding by sessions could otherwise let a single session inflate the
        // batch to the full pending-share cap, and, together with the in-flight batch cap, keep tens of thousands
        // of shares outside the pending accounting.
        size_t sharesAdded{0};
        IterateNodesRandom(
            nodeStates,
            [&]() {
                return sharesAdded < maxShares;
                // TODO: remove NO_THREAD_SAFETY_ANALYSIS
                // using here template IterateNodesRandom makes impossible to use lock annotation
            },
            [&](NodeId nodeId, CSigSharesNodeState& ns) NO_THREAD_SAFETY_ANALYSIS {
                if (ns.pendingIncomingSigShares.Empty()) {
                    return false;
                }
                const auto& sigShare = *ns.pendingIncomingSigShares.GetFirst();

                AssertLockHeld(cs);
                if (const bool alreadyHave = this->sigShares.Has(sigShare.GetKey()); !alreadyHave) {
                    retSigShares[nodeId].emplace_back(sigShare);
                    ++sharesAdded;
                }
                ns.pendingIncomingSigShares.Erase(sigShare.GetKey());
                return !ns.pendingIncomingSigShares.Empty();
            },
            rnd);

        if (retSigShares.empty()) {
            return false;
        }

        // Determine if there is still work left in any node state after pulling this batch
        more_work = std::any_of(nodeStates.begin(), nodeStates.end(),
                                [](const auto& entry) {
                                    const auto& ns = entry.second;
                                    return !ns.pendingIncomingSigShares.Empty();
                                });
    }

    // For the convenience of the caller, also build a map of quorumHash -> quorum

    for (const auto& [_, vecSigShares] : retSigShares) {
        for (const auto& sigShare : vecSigShares) {
            auto llmqType = sigShare.getLlmqType();

            auto k = std::make_pair(llmqType, sigShare.getQuorumHash());
            if (retQuorums.count(k) != 0) {
                continue;
            }

            auto quorum = qman.GetQuorum(llmqType, sigShare.getQuorumHash());
            // Despite constructing a convenience map, we assume that the quorum *must* be present and
            // hold its verification vector. The absence of either might indicate an inconsistent
            // internal state, so we should report nothing instead of reporting flawed data.
            if (!quorum || !quorum->HasVerificationVector()) {
                LogPrintf("%s: ERROR! Unexpected missing quorum or verification vector with llmqType=%d, "
                          "quorumHash=%s\n",
                          __func__, std23::to_underlying(llmqType), sigShare.getQuorumHash().ToString());
                retSigShares.clear();
                retQuorums.clear();
                return false;
            }
            retQuorums.try_emplace(k, quorum);
        }
    }

    return more_work;
}

// It's ensured that no duplicates are passed to this method
std::vector<std::shared_ptr<CRecoveredSig>> CSigSharesManager::ProcessPendingSigShares(
    const std::vector<CSigShare>& sigSharesToProcess,
    const std::unordered_map<std::pair<Consensus::LLMQType, uint256>, CQuorumCPtr, StaticSaltedHasher>& quorums)
{
    cxxtimer::Timer t(true);
    std::vector<std::shared_ptr<CRecoveredSig>> recovered_sigs;
    for (const auto& sigShare : sigSharesToProcess) {
        auto quorumKey = std::make_pair(sigShare.getLlmqType(), sigShare.getQuorumHash());
        auto rs = ProcessSigShare(sigShare, quorums.at(quorumKey));
        if (rs != nullptr) {
            recovered_sigs.emplace_back(std::move(rs));
        }
    }
    t.stop();

    LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- processed sigShare batch. shares=%d, time=%ds\n", __func__,
             sigSharesToProcess.size(), t.count());
    return recovered_sigs;
}

// sig shares are already verified when entering this method
std::shared_ptr<CRecoveredSig> CSigSharesManager::ProcessSigShare(const CSigShare& sigShare, const CQuorumCPtr& quorum)
{
    auto llmqType = quorum->params.type;

    const bool isAllMembersConnectedEnabled = IsAllMembersConnectedEnabled(llmqType, m_sporkman);

    // prepare node set for direct-push in case this is our sig share
    std::vector<NodeId> quorumNodes;
    if (!isAllMembersConnectedEnabled &&
        sigShare.getQuorumMember() == quorum->GetMemberIndex(m_mn_activeman.GetProTxHash())) {
        quorumNodes = m_connman.GetMasternodeQuorumNodes(sigShare.getLlmqType(), sigShare.getQuorumHash());
    }

    if (sigman.HasRecoveredSigForSigning(llmqType, sigShare.getId(), sigShare.getMsgHash())) {
        return nullptr;
    }

    bool canTryRecovery = false;
    {
        LOCK(cs);

        if (!sigShares.Add(sigShare.GetKey(), sigShare)) {
            return nullptr;
        }
        if (!isAllMembersConnectedEnabled) {
            sigSharesQueuedToAnnounce.Add(sigShare.GetKey(), true);
        }

        m_session_table.OnShareAdded(sigShare.GetSignHash(), GetTime<std::chrono::seconds>().count());

        // don't announce and wait for other nodes to request this share and directly send it to them
        // there is no way the other nodes know about this share as this is the one created on this node
        for (auto otherNodeId : quorumNodes) {
            auto& nodeState = nodeStates[otherNodeId];
            auto& session = nodeState.GetOrCreateSessionFromShare(sigShare);
            session.quorum = quorum;
            session.requested.Set(sigShare.getQuorumMember(), true);
            session.knows.Set(sigShare.getQuorumMember(), true);
        }

        size_t sigShareCount = sigShares.CountForSignHash(sigShare.GetSignHash());
        if (sigShareCount >= static_cast<size_t>(quorum->params.threshold)) {
            canTryRecovery = true;
        } else if (isAllMembersConnectedEnabled) {
            MaybeStartOptimisticRecovery(quorum, sigShare.GetSignHash());
        }
    }
    if (!canTryRecovery) return nullptr;

    return TryRecoverSig(*quorum, sigShare.getId(), sigShare.getMsgHash());
}

std::shared_ptr<CRecoveredSig> CSigSharesManager::TryRecoverSig(const CQuorum& quorum, const uint256& id,
                                                                const uint256& msgHash)
{
    if (sigman.HasRecoveredSigForSigning(quorum.params.type, id, msgHash)) {
        return nullptr;
    }

    std::vector<CBLSSignature> sigSharesForRecovery;
    std::vector<CBLSId> idsForRecovery;
    {
        LOCK(cs);

        auto signHash = SignHash(quorum.params.type, quorum.qc->quorumHash, id, msgHash).Get();
        const auto* sigSharesForSignHash = sigShares.GetAllForSignHash(signHash);
        if (sigSharesForSignHash == nullptr) {
            return nullptr;
        }

        std::shared_ptr<CRecoveredSig> singleMemberRecoveredSig;
        if (quorum.params.is_single_member()) {
            if (sigSharesForSignHash->empty()) {
                LogPrint(BCLog::LLMQ_SIGS,
                         "CSigSharesManager::%s -- impossible to recover single-node signature - no shares yet. id=%s, "
                         "msgHash=%s\n",
                         __func__, id.ToString(), msgHash.ToString());
                return nullptr;
            }
            const auto& sigShare = sigSharesForSignHash->begin()->second;
            CBLSSignature recoveredSig = sigShare.sigShare.Get();
            LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- recover single-node signature. id=%s, msgHash=%s\n",
                     __func__, id.ToString(), msgHash.ToString());

            singleMemberRecoveredSig = std::make_shared<CRecoveredSig>(quorum.params.type, quorum.qc->quorumHash, id, msgHash,
                                                      recoveredSig);
        }

        sigSharesForRecovery.reserve(static_cast<size_t>(quorum.params.threshold));
        idsForRecovery.reserve(static_cast<size_t>(quorum.params.threshold));
        for (auto it = sigSharesForSignHash->begin(); it != sigSharesForSignHash->end() && sigSharesForRecovery.size() < static_cast<size_t>(quorum.params.threshold); ++it) {
            const auto& sigShare = it->second;
            sigSharesForRecovery.emplace_back(sigShare.sigShare.Get());
            idsForRecovery.emplace_back(quorum.members[sigShare.getQuorumMember()]->proTxHash);
        }

        // check if we can recover the final signature
        if (sigSharesForRecovery.size() < static_cast<size_t>(quorum.params.threshold)) {
            return nullptr;
        }
        if (quorum.params.is_single_member()) {
            return singleMemberRecoveredSig; // end of single-quorum processing
        }
    }

    // now recover it
    cxxtimer::Timer t(true);
    CBLSSignature recoveredSig;
    if (!recoveredSig.Recover(sigSharesForRecovery, idsForRecovery)) {
        LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- failed to recover signature. id=%s, msgHash=%s, time=%d\n", __func__,
                  id.ToString(), msgHash.ToString(), t.count());
        return nullptr;
    }

    LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- recovered signature. id=%s, msgHash=%s, time=%d\n", __func__,
              id.ToString(), msgHash.ToString(), t.count());

    auto rs = std::make_shared<CRecoveredSig>(quorum.params.type, quorum.qc->quorumHash, id, msgHash, recoveredSig);

    // There should actually be no need to verify the self-recovered signatures as it should always succeed. Let's
    // however still verify it from time to time, so that we have a chance to catch bugs. We do only this sporadic
    // verification because this is unbatched and thus slow verification that happens here.
    if (((recoveredSigsCounter++) % 100) == 0) {
        auto signHash = rs->buildSignHash();
        bool valid = recoveredSig.VerifyInsecure(quorum.qc->quorumPublicKey, signHash.Get());
        if (!valid) {
            // this should really not happen as we have verified all signature shares before
            LogPrintf("CSigSharesManager::%s -- own recovered signature is invalid. id=%s, msgHash=%s\n", __func__,
                      id.ToString(), msgHash.ToString());
            return nullptr;
        }
    }
    return rs;
}

std::vector<CDeterministicMNCPtr> CSigSharesManager::GetRecoveryMemberOrder(const CQuorum& quorum, const uint256& id)
{
    std::vector<std::pair<uint256, CDeterministicMNCPtr>> v;
    v.reserve(quorum.members.size());
    for (const auto& dmn : quorum.members) {
        auto h = ::SerializeHash(std::make_pair(dmn->proTxHash, id));
        v.emplace_back(h, dmn);
    }
    std::sort(v.begin(), v.end());

    std::vector<CDeterministicMNCPtr> order;
    order.reserve(v.size());
    for (auto& [_, dmn] : v) {
        order.emplace_back(std::move(dmn));
    }
    return order;
}

CDeterministicMNCPtr CSigSharesManager::SelectMemberForRecovery(const CQuorum& quorum, const uint256& id, int attempt)
{
    assert(attempt < quorum.params.recoveryMembers);

    const auto order{GetRecoveryMemberOrder(quorum, id)};
    return order[attempt % order.size()];
}

bool CSigSharesManager::AsyncSignIfMember(Consensus::LLMQType llmqType, const uint256& id,
                                          const uint256& msgHash, const uint256& quorumHash, bool allowReSign,
                                          bool allowDiffMsgHashSigning)
{
    AssertLockNotHeld(cs_pendingSigns);

    if (m_mn_activeman.GetProTxHash().IsNull()) return false;
    const auto llmq_params_opt{m_chainman.GetLLMQAtTip(llmqType).params};
    if (!llmq_params_opt.has_value()) return false;

    auto quorum = [&]() {
        if (quorumHash.IsNull()) {
            // This might end up giving different results on different members
            // This might happen when we are on the brink of confirming a new quorum
            // This gives a slight risk of not getting enough shares to recover a signature
            // But at least it shouldn't be possible to get conflicting recovered signatures
            // TODO fix this by re-signing when the next block arrives, but only when that block results in a change of
            // the quorum list and no recovered signature has been created in the mean time
            CChain& active_chain = *WITH_LOCK(::cs_main, return &m_chainman.ActiveChain());
            return SelectQuorumForSigning(*llmq_params_opt, active_chain, qman, id);
        } else {
            return qman.GetQuorum(llmqType, quorumHash);
        }
    }();

    if (!quorum) {
        LogPrint(BCLog::LLMQ, "CSigningManager::%s -- failed to select quorum. id=%s, msgHash=%s\n", __func__,
                 id.ToString(), msgHash.ToString());
        return false;
    }

    if (!quorum->IsValidMember(m_mn_activeman.GetProTxHash())) {
        return false;
    }

    {
        auto& db = sigman.GetDb();
        bool hasVoted = db.HasVotedOnId(llmqType, id);
        if (hasVoted) {
            uint256 prevMsgHash;
            db.GetVoteForId(llmqType, id, prevMsgHash);
            if (msgHash != prevMsgHash) {
                if (allowDiffMsgHashSigning) {
                    LogPrintf("%s -- already voted for id=%s and msgHash=%s. Signing for different "
                              "msgHash=%s\n",
                              __func__, id.ToString(), prevMsgHash.ToString(), msgHash.ToString());
                    hasVoted = false;
                } else {
                    LogPrintf("%s -- already voted for id=%s and msgHash=%s. Not voting on "
                              "conflicting msgHash=%s\n",
                              __func__, id.ToString(), prevMsgHash.ToString(), msgHash.ToString());
                    return false;
                }
            } else if (allowReSign) {
                LogPrint(BCLog::LLMQ, "%s -- already voted for id=%s and msgHash=%s. Resigning!\n", __func__,
                         id.ToString(), prevMsgHash.ToString());
            } else {
                LogPrint(BCLog::LLMQ, "%s -- already voted for id=%s and msgHash=%s. Not voting again.\n", __func__,
                         id.ToString(), prevMsgHash.ToString());
                return false;
            }
        }

        if (sigman.HasRecoveredSigForSigning(llmqType, id, msgHash)) {
            // no need to sign it if we already have a recovered sig
            return true;
        }
        if (!hasVoted) {
            db.WriteVoteForId(llmqType, id, msgHash);
        }
    }

    if (allowReSign) {
        // Signing again is activity on this session, but a re-created share only duplicates ours and does not
        // refresh it. Restart the timeout so Cleanup does not drop the shares we hold before they are re-announced.
        const uint256 signHash{SignHash(llmqType, quorum->qc->quorumHash, id, msgHash).Get()};
        WITH_LOCK(cs, m_session_table.OnReSigned(signHash, GetTime<std::chrono::seconds>().count()));
        // make us re-announce all known shares (other nodes might have run into a timeout)
        ForceReAnnouncement(*quorum, llmqType, id, msgHash);
    }
    AsyncSign(std::move(quorum), id, msgHash);

    return true;
}

void CSigSharesManager::CollectSigSharesToRequest(std::unordered_map<NodeId, Uint256HashMap<CSigSharesInv>>& sigSharesToRequest)
{
    AssertLockHeld(cs);

    int64_t now = GetTime<std::chrono::seconds>().count();
    const size_t maxRequestsForNode = 32;

    // avoid requesting from same nodes all the time
    std::vector<NodeId> shuffledNodeIds;
    shuffledNodeIds.reserve(nodeStates.size());
    for (const auto& [nodeId, nodeState] : nodeStates) {
        if (nodeState.sessions.empty()) {
            continue;
        }
        shuffledNodeIds.emplace_back(nodeId);
    }
    Shuffle(shuffledNodeIds.begin(), shuffledNodeIds.end(), rnd);

    for (const auto& nodeId : shuffledNodeIds) {
        auto& nodeState = nodeStates[nodeId];

        if (nodeState.banned) {
            continue;
        }

        nodeState.requestedSigShares.EraseIf([&now, &nodeId](const SigShareKey& k, int64_t t) {
            if (now - t >= SIG_SHARE_REQUEST_TIMEOUT) {
                // timeout while waiting for this one, so retry it with another node
                LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::CollectSigSharesToRequest -- timeout while waiting for %s-%d, node=%d\n",
                         k.first.ToString(), k.second, nodeId);
                return true;
            }
            return false;
        });

        decltype(sigSharesToRequest.begin()->second)* invMap = nullptr;

        for (auto& [signHash, session] : nodeState.sessions) {
            if (IsAllMembersConnectedEnabled(session.llmqType, m_sporkman)) {
                continue;
            }

            if (sigman.HasRecoveredSigForSession(signHash)) {
                continue;
            }

            for (const auto i : util::irange(session.announced.inv.size())) {
                if (!session.announced.inv[i]) {
                    continue;
                }
                auto k = std::make_pair(signHash, static_cast<uint16_t>(i));
                if (sigShares.Has(k)) {
                    // we already have it
                    session.announced.inv[i] = false;
                    continue;
                }
                if (nodeState.requestedSigShares.Size() >= maxRequestsForNode) {
                    // too many pending requests for this node
                    break;
                }
                if (auto *const p = sigSharesRequested.Get(k)) {
                    if (now - p->second >= SIG_SHARE_REQUEST_TIMEOUT && nodeId != p->first) {
                        // other node timed out, re-request from this node
                        LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- other node timeout while waiting for %s-%d, re-request from=%d, node=%d\n", __func__,
                                 k.first.ToString(), k.second, nodeId, p->first);
                    } else {
                        continue;
                    }
                }
                // if we got this far we should do a request

                // track when we initiated the request so that we can detect timeouts
                nodeState.requestedSigShares.Add(k, now);

                // don't request it from other nodes until a timeout happens
                auto& r = sigSharesRequested.GetOrAdd(k);
                r.first = nodeId;
                r.second = now;

                if (invMap == nullptr) {
                    invMap = &sigSharesToRequest[nodeId];
                }
                auto& inv = (*invMap)[signHash];
                if (inv.inv.empty()) {
                    const auto& llmq_params_opt = Params().GetLLMQ(session.llmqType);
                    assert(llmq_params_opt.has_value());
                    inv.Init(llmq_params_opt->size);
                }
                inv.inv[k.second] = true;

                // don't request it again from this node
                session.announced.inv[i] = false;
            }
        }
    }
}

void CSigSharesManager::CollectSigSharesToSend(std::unordered_map<NodeId, Uint256HashMap<CBatchedSigShares>>& sigSharesToSend)
{
    AssertLockHeld(cs);

    for (auto& [nodeId, nodeState] : nodeStates) {
        if (nodeState.banned) {
            continue;
        }

        decltype(sigSharesToSend.begin()->second)* sigSharesToSend2 = nullptr;

        for (auto& [signHash, session] : nodeState.sessions) {
            if (IsAllMembersConnectedEnabled(session.llmqType, m_sporkman)) {
                continue;
            }

            if (sigman.HasRecoveredSigForSession(signHash)) {
                continue;
            }

            CBatchedSigShares batchedSigShares;
            batchedSigShares.curve = Consensus::LLMQCurve(session.llmqType);

            for (const auto i : util::irange(session.requested.inv.size())) {
                if (!session.requested.inv[i]) {
                    continue;
                }
                session.requested.inv[i] = false;

                auto k = std::make_pair(signHash, static_cast<uint16_t>(i));
                const CSigShare* sigShare = sigShares.Get(k);
                if (sigShare == nullptr) {
                    // he requested something we don't have
                    session.requested.inv[i] = false;
                    continue;
                }

                batchedSigShares.sigShares.emplace_back(static_cast<uint16_t>(i), sigShare->sigShare);
            }

            if (!batchedSigShares.sigShares.empty()) {
                if (sigSharesToSend2 == nullptr) {
                    // only create the map if we actually add a batched sig
                    sigSharesToSend2 = &sigSharesToSend[nodeId];
                }
                sigSharesToSend2->try_emplace(signHash, std::move(batchedSigShares));
            }
        }
    }
}

void CSigSharesManager::CollectSigSharesToSendConcentrated(std::unordered_map<NodeId, std::vector<CSigShare>>& sigSharesToSend, const std::vector<CNode*>& vNodes)
{
    AssertLockHeld(cs);

    Uint256HashMap<CNode*> proTxToNode;
    for (const auto& pnode : vNodes) {
        auto verifiedProRegTxHash = pnode->GetVerifiedProRegTxHash();
        if (verifiedProRegTxHash.IsNull()) {
            continue;
        }
        proTxToNode.try_emplace(verifiedProRegTxHash, pnode);
    }

    auto curTime = GetTime<std::chrono::milliseconds>().count();
    const uint256 myProTxHash{m_mn_activeman.GetProTxHash()};

    for (auto& signedSession : m_session_table.OwnShares()) {
        const auto& quorum = *signedSession.quorum;
        if (!IsAllMembersConnectedEnabled(quorum.params.type, m_sporkman)) {
            continue;
        }

        if (signedSession.attempt >= quorum.params.recoveryMembers || curTime < signedSession.nextAttemptTime) {
            continue;
        }

        // Waiting out the timeout on a member that can't take our share only delays recovery, so go straight to
        // the next valid, connected one in the same deterministic order. If there is none, keep the old behaviour.
        const auto order{GetRecoveryMemberOrder(quorum, signedSession.sigShare.getId())};
        for (int attempt = signedSession.attempt; attempt < quorum.params.recoveryMembers; ++attempt) {
            const auto& proTxHash = order[attempt % order.size()]->proTxHash;
            if (quorum.IsValidMember(proTxHash) && (proTxHash == myProTxHash || proTxToNode.contains(proTxHash))) {
                if (attempt != signedSession.attempt) {
                    LogPrint(BCLog::LLMQ_SIGS,
                             "CSigSharesManager::%s -- signHash=%s, skipped %d unreachable recovery members\n",
                             __func__, signedSession.sigShare.GetSignHash().ToString(), attempt - signedSession.attempt);
                }
                signedSession.attempt = attempt;
                break;
            }
        }

        int64_t waitTime = exp2(signedSession.sendCount) * EXP_SEND_FOR_RECOVERY_TIMEOUT;
        waitTime = std::min(MAX_SEND_FOR_RECOVERY_TIMEOUT, waitTime);
        signedSession.nextAttemptTime = curTime + waitTime;
        const auto& dmn = order[signedSession.attempt % order.size()];
        signedSession.attempt++;
        signedSession.sendCount++;

        LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- signHash=%s, sending to %s, attempt=%d\n", __func__,
                 signedSession.sigShare.GetSignHash().ToString(), dmn->proTxHash.ToString(), signedSession.attempt);

        auto it = proTxToNode.find(dmn->proTxHash);
        if (it == proTxToNode.end()) {
            continue;
        }

        auto& m = sigSharesToSend[it->second->GetId()];
        m.emplace_back(signedSession.sigShare);
    }
}

void CSigSharesManager::CollectSigSharesToAnnounce(std::unordered_map<NodeId, Uint256HashMap<CSigSharesInv>>& sigSharesToAnnounce)
{
    AssertLockHeld(cs);

    std::unordered_map<std::pair<Consensus::LLMQType, uint256>, std::unordered_set<NodeId>, StaticSaltedHasher> quorumNodesMap;

    // TODO: remove NO_THREAD_SAFETY_ANALYSIS
    // using here template ForEach makes impossible to use lock annotation
    sigSharesQueuedToAnnounce.ForEach([this, &quorumNodesMap, &sigSharesToAnnounce](const SigShareKey& sigShareKey,
                                                                                    bool) NO_THREAD_SAFETY_ANALYSIS {
        AssertLockHeld(cs);
        const auto& signHash = sigShareKey.first;
        auto quorumMember = sigShareKey.second;
        const CSigShare* sigShare = sigShares.Get(sigShareKey);
        if (sigShare == nullptr) {
            return;
        }

        // announce to the nodes which we know through the intra-quorum-communication system
        auto quorumKey = std::make_pair(sigShare->getLlmqType(), sigShare->getQuorumHash());
        auto it = quorumNodesMap.find(quorumKey);
        if (it == quorumNodesMap.end()) {
            auto nodeIds = m_connman.GetMasternodeQuorumNodes(quorumKey.first, quorumKey.second);
            it = quorumNodesMap.emplace(std::piecewise_construct, std::forward_as_tuple(quorumKey), std::forward_as_tuple(nodeIds.begin(), nodeIds.end())).first;
        }

        const auto& quorumNodes = it->second;

        for (const auto& nodeId : quorumNodes) {
            auto& nodeState = nodeStates[nodeId];

            if (nodeState.banned) {
                continue;
            }

            auto& session = nodeState.GetOrCreateSessionFromShare(*sigShare);

            if (session.knows.inv[quorumMember]) {
                // he already knows that one
                continue;
            }

            auto& inv = sigSharesToAnnounce[nodeId][signHash];
            if (inv.inv.empty()) {
                const auto& llmq_params_opt = Params().GetLLMQ(sigShare->getLlmqType());
                assert(llmq_params_opt.has_value());
                inv.Init(llmq_params_opt->size);
            }
            inv.inv[quorumMember] = true;
            session.knows.inv[quorumMember] = true;
        }
    });

    // don't announce these anymore
    sigSharesQueuedToAnnounce.Clear();
}

bool CSigSharesManager::SendMessages(bool own_shares_only)
{
    std::unordered_map<NodeId, Uint256HashMap<CSigSharesInv>> sigSharesToRequest;
    std::unordered_map<NodeId, Uint256HashMap<CBatchedSigShares>> sigShareBatchesToSend;
    std::unordered_map<NodeId, std::vector<CSigShare>> sigSharesToSend;
    std::unordered_map<NodeId, Uint256HashMap<CSigSharesInv>> sigSharesToAnnounce;
    std::unordered_map<NodeId, std::vector<CSigSesAnn>> sigSessionAnnouncements;

    auto addSigSesAnnIfNeeded = [&](NodeId nodeId, const uint256& signHash) EXCLUSIVE_LOCKS_REQUIRED(cs) {
        AssertLockHeld(cs);
        auto& nodeState = nodeStates[nodeId];
        auto* session = nodeState.GetSessionBySignHash(signHash);
        assert(session);
        while (session->sendSessionId == UNINITIALIZED_SESSION_ID) {
            const uint32_t session_id{GetRand<uint32_t>()};
            if (std::ranges::all_of(nodeState.sessions,
                                    [&session_id](const auto& s) { return s.second.sendSessionId != session_id; })) {
                // No session is using this id yet
                session->sendSessionId = session_id;
                sigSessionAnnouncements[nodeId].emplace_back(/*sessionId=*/session->sendSessionId, /*llmqType=*/session->llmqType,
                                                             /*quorumHash=*/session->quorumHash, /*id=*/session->id,
                                                             /*msgHash=*/session->msgHash);
            }
            // It's very unlikely that there is a session with the same id,
            // but if there is one we just start over and pick another id
        }
        return session->sendSessionId;
    };

    const CConnman::NodesSnapshot snap{m_connman, /* cond = */ CConnman::FullyConnectedOnly};
    {
        m_own_share_unsent = false;
        LOCK(cs);
        if (!own_shares_only) {
            CollectSigSharesToRequest(sigSharesToRequest);
            CollectSigSharesToSend(sigShareBatchesToSend);
            CollectSigSharesToAnnounce(sigSharesToAnnounce);
        }
        CollectSigSharesToSendConcentrated(sigSharesToSend, snap.Nodes());

        for (auto& [nodeId, sigShareMap] : sigSharesToRequest) {
            for (auto& [hash, sigShareInv] : sigShareMap) {
                sigShareInv.sessionId = addSigSesAnnIfNeeded(nodeId, hash);
            }
        }
        for (auto& [nodeId, sigShareBatchesMap] : sigShareBatchesToSend) {
            for (auto& [hash, sigShareBatch] : sigShareBatchesMap) {
                sigShareBatch.sessionId = addSigSesAnnIfNeeded(nodeId, hash);
            }
        }
        for (auto& [nodeId, sigShareMap] : sigSharesToAnnounce) {
            for (auto& [hash, sigShareInv] : sigShareMap) {
                sigShareInv.sessionId = addSigSesAnnIfNeeded(nodeId, hash);
            }
        }
    }

    bool didSend = false;

    for (auto& pnode : snap.Nodes()) {

        if (const auto it1 = sigSessionAnnouncements.find(pnode->GetId()); it1 != sigSessionAnnouncements.end()) {
            std::vector<CSigSesAnn> msgs;
            msgs.reserve(it1->second.size());
            for (auto& sigSesAnn : it1->second) {
                LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::SendMessages -- QSIGSESANN signHash=%s, sessionId=%d, node=%d\n",
                         sigSesAnn.buildSignHash().ToString(), sigSesAnn.getSessionId(), pnode->GetId());
                msgs.emplace_back(sigSesAnn);
                if (msgs.size() == MAX_MSGS_CNT_QSIGSESANN) {
                    m_connman.PushMessage(pnode, NetMsg::Make(NetMsgType::QSIGSESANN, msgs));
                    msgs.clear();
                    didSend = true;
                }
            }
            if (!msgs.empty()) {
                m_connman.PushMessage(pnode, NetMsg::Make(NetMsgType::QSIGSESANN, msgs));
                didSend = true;
            }
        }

        if (const auto it = sigSharesToRequest.find(pnode->GetId()); it != sigSharesToRequest.end()) {
            std::vector<CSigSharesInv> msgs;
            for (const auto& [signHash, inv] : it->second) {
                assert(inv.CountSet() != 0);
                LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::SendMessages -- QGETSIGSHARES signHash=%s, inv={%s}, node=%d\n",
                         signHash.ToString(), inv.ToString(), pnode->GetId());
                msgs.emplace_back(inv);
                if (msgs.size() == MAX_MSGS_CNT_QSIGSHARES) {
                    m_connman.PushMessage(pnode, NetMsg::Make(NetMsgType::QGETSIGSHARES, msgs));
                    msgs.clear();
                    didSend = true;
                }
            }
            if (!msgs.empty()) {
                m_connman.PushMessage(pnode, NetMsg::Make(NetMsgType::QGETSIGSHARES, msgs));
                didSend = true;
            }
        }

        if (const auto jt = sigShareBatchesToSend.find(pnode->GetId()); jt != sigShareBatchesToSend.end()) {
            for (const BLSCurve curve : {BLSCurve::Bls12_381, BLSCurve::Bls24_509}) {
                const char* const msg_type{curve == BLSCurve::Bls24_509 ? NetMsgType::QBSIGSHARES24
                                                                        : NetMsgType::QBSIGSHARES};
                size_t totalSigsCount = 0;
                std::vector<CBatchedSigShares> msgs;
                for (const auto& [signHash, inv] : jt->second) {
                    if (inv.curve != curve) continue;
                    assert(!inv.sigShares.empty());
                    LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::SendMessages -- %s signHash=%s, inv={%s}, node=%d\n",
                             msg_type, signHash.ToString(), inv.ToInvString(), pnode->GetId());
                    if (totalSigsCount + inv.sigShares.size() > MAX_MSGS_TOTAL_BATCHED_SIGS) {
                        m_connman.PushMessage(pnode, NetMsg::Make(msg_type, msgs));
                        msgs.clear();
                        totalSigsCount = 0;
                        didSend = true;
                    }
                    totalSigsCount += inv.sigShares.size();
                    msgs.emplace_back(inv);
                }
                if (!msgs.empty()) {
                    m_connman.PushMessage(pnode, NetMsg::Make(msg_type, std::move(msgs)));
                    didSend = true;
                }
            }
        }

        if (const auto kt = sigSharesToAnnounce.find(pnode->GetId()); kt != sigSharesToAnnounce.end()) {
            std::vector<CSigSharesInv> msgs;
            for (const auto& [signHash, inv] : kt->second) {
                assert(inv.CountSet() != 0);
                LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::SendMessages -- QSIGSHARESINV signHash=%s, inv={%s}, node=%d\n",
                         signHash.ToString(), inv.ToString(), pnode->GetId());
                msgs.emplace_back(inv);
                if (msgs.size() == MAX_MSGS_CNT_QSIGSHARES) {
                    m_connman.PushMessage(pnode, NetMsg::Make(NetMsgType::QSIGSHARESINV, msgs));
                    msgs.clear();
                    didSend = true;
                }
            }
            if (!msgs.empty()) {
                m_connman.PushMessage(pnode, NetMsg::Make(NetMsgType::QSIGSHARESINV, msgs));
                didSend = true;
            }
        }

        auto lt = sigSharesToSend.find(pnode->GetId());
        if (lt != sigSharesToSend.end()) {
            std::vector<CSigShare> msgs;
            for (auto& sigShare : lt->second) {
                LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::SendMessages -- QSIGSHARE signHash=%s, node=%d\n",
                         sigShare.GetSignHash().ToString(), pnode->GetId());
                msgs.emplace_back(std::move(sigShare));
                if (msgs.size() == MAX_MSGS_SIG_SHARES) {
                    m_connman.PushMessage(pnode, NetMsg::Make(NetMsgType::QSIGSHARE, msgs));
                    msgs.clear();
                    didSend = true;
                }
            }
            if (!msgs.empty()) {
                m_connman.PushMessage(pnode, NetMsg::Make(NetMsgType::QSIGSHARE, msgs));
                didSend = true;
            }
        }
    }

    return didSend;
}

bool CSigSharesManager::GetSessionInfoByRecvId(NodeId nodeId, uint32_t sessionId, CSigSharesNodeState::SessionInfo& retInfo)
{
    LOCK(cs);
    return nodeStates[nodeId].GetSessionInfoByRecvId(sessionId, retInfo);
}

CSigShare CSigSharesManager::RebuildSigShare(const CSigSharesNodeState::SessionInfo& session, const std::pair<uint16_t, CBLSLazySignature>& in)
{
    const auto& [member, sig] = in;
    CSigShare sigShare(session.llmqType, session.quorumHash, session.id, session.msgHash, member, sig);
    sigShare.UpdateKey();
    return sigShare;
}

void CSigSharesManager::Cleanup()
{
    constexpr auto CLEANUP_INTERVAL{5s};
    if (!cleanupThrottler.TryCleanup(CLEANUP_INTERVAL)) {
        return;
    }

    // This map is first filled with all quorums found in all sig shares. Then we move all inactive or unresolvable
    // quorums to inactiveQuorums and loop through all sig shares again to delete the sessions belonging to them. cs is
    // not held in between, so a sig share for a quorum that was not checked can appear; only checked quorums are swept.
    // We also use this map as a cache when we later need to resolve quorumHash -> quorumPtr (as GetQuorum() requires
    // cs_main, leading to deadlocks with cs held)
    std::unordered_map<std::pair<Consensus::LLMQType, uint256>, CQuorumCPtr, StaticSaltedHasher> quorums;
    std::unordered_set<std::pair<Consensus::LLMQType, uint256>, StaticSaltedHasher> inactiveQuorums;

    {
        LOCK(cs);
        sigShares.ForEach([&quorums](const SigShareKey&, const CSigShare& sigShare) {
            quorums.try_emplace(std::make_pair(sigShare.getLlmqType(), sigShare.getQuorumHash()), nullptr);
        });
    }

    // Find quorums which became inactive
    for (auto it = quorums.begin(); it != quorums.end(); ) {
        if (IsQuorumActive(it->first.first, qman, it->first.second)) {
            auto quorum = qman.GetQuorum(it->first.first, it->first.second);
            if (quorum) {
                it->second = quorum;
                ++it;
                continue;
            }
        }
        inactiveQuorums.emplace(it->first);
        it = quorums.erase(it);
    }

    {
        // Now delete sessions which are for inactive quorums
        LOCK(cs);
        Uint256HashSet inactiveQuorumSessions;
        sigShares.ForEach([&inactiveQuorums, &inactiveQuorumSessions](const SigShareKey&, const CSigShare& sigShare) {
            if (inactiveQuorums.count(std::make_pair(sigShare.getLlmqType(), sigShare.getQuorumHash())) != 0) {
                inactiveQuorumSessions.emplace(sigShare.GetSignHash());
            }
        });
        for (const auto& signHash : inactiveQuorumSessions) {
            RemoveSigSharesForSession(signHash);
        }
    }

    {
        LOCK(cs);

        // Remove sessions which were successfully recovered
        Uint256HashSet doneSessions;
        for (const auto& signHash : m_session_table.SignHashes()) {
            if (sigman.HasRecoveredSigForSession(signHash)) {
                doneSessions.emplace(signHash);
            }
        }
        for (const auto& signHash : doneSessions) {
            RemoveSigSharesForSession(signHash);
        }

        // Remove sessions which timed out
        const int64_t now = GetTime<std::chrono::seconds>().count();
        for (const auto& signHash : m_session_table.CollectTimedOut(now, SESSION_NEW_SHARES_TIMEOUT)) {

            if (const size_t count = sigShares.CountForSignHash(signHash); count > 0) {
                const auto* m = sigShares.GetAllForSignHash(signHash);
                assert(m);

                const auto& oneSigShare = m->begin()->second;

                std::string strMissingMembers;
                if (LogAcceptDebug(BCLog::LLMQ_SIGS)) {
                    if (const auto quorumIt = quorums.find(std::make_pair(oneSigShare.getLlmqType(), oneSigShare.getQuorumHash())); quorumIt != quorums.end()) {
                        const auto& quorum = quorumIt->second;
                        for (const auto i : util::irange(quorum->members.size())) {
                            if (m->count(static_cast<uint16_t>(i)) == 0) {
                                const auto& dmn = quorum->members[i];
                                strMissingMembers += strprintf("\n  %s", dmn->proTxHash.ToString());
                            }
                        }
                    }
                }

                LogPrintLevel(BCLog::LLMQ_SIGS, BCLog::Level::Info,
                              "CSigSharesManager::%s -- signing session timed out. signHash=%s, id=%s, msgHash=%s, "
                              "sigShareCount=%d, missingMembers=%s\n",
                              __func__, signHash.ToString(), oneSigShare.getId().ToString(),
                              oneSigShare.getMsgHash().ToString(), count, strMissingMembers);
            } else {
                LogPrint(BCLog::LLMQ_SIGS,
                         "CSigSharesManager::%s -- signing session timed out. signHash=%s, sigShareCount=0\n", __func__,
                         signHash.ToString());
            }
            RemoveSigSharesForSession(signHash);
        }
    }

    // Find node states for peers that disappeared from CConnman
    std::unordered_set<NodeId> nodeStatesToDelete;
    {
        LOCK(cs);
        for (const auto& [nodeId, _] : nodeStates) {
            nodeStatesToDelete.emplace(nodeId);
        }
    }
    m_connman.ForEachNode([&nodeStatesToDelete](const CNode* pnode) { nodeStatesToDelete.erase(pnode->GetId()); });

    // Now delete these node states
    LOCK(cs);
    for (const auto& nodeId : nodeStatesToDelete) {
        auto it = nodeStates.find(nodeId);
        if (it == nodeStates.end()) {
            continue;
        }
        // remove global requested state to force a re-request from another node
        // TODO: remove NO_THREAD_SAFETY_ANALYSIS
        // using here template ForEach makes impossible to use lock annotation
        it->second.requestedSigShares.ForEach([this](const SigShareKey& k, bool) NO_THREAD_SAFETY_ANALYSIS {
            AssertLockHeld(cs);
            sigSharesRequested.Erase(k);
        });
        nodeStates.erase(nodeId);
    }
}

void CSigSharesManager::RemoveSigSharesForSession(const uint256& signHash)
{
    AssertLockHeld(cs);

    for (auto& [_, nodeState] : nodeStates) {
        nodeState.RemoveSession(signHash);
    }

    sigSharesRequested.EraseAllForSignHash(signHash);
    sigSharesQueuedToAnnounce.EraseAllForSignHash(signHash);
    sigShares.EraseAllForSignHash(signHash);
    m_session_table.Erase(signHash);
}

void CSigSharesManager::RemoveNodesIf(std::function<bool(NodeId)> predicate)
{
    LOCK(cs);
    for (auto it = nodeStates.begin(); it != nodeStates.end();) {
        if (predicate(it->first)) {
            // re-request sigshares from other nodes
            // TODO: remove NO_THREAD_SAFETY_ANALYSIS
            // using here template ForEach makes impossible to use lock annotation
            it->second.requestedSigShares.ForEach([this](const SigShareKey& k, int64_t) NO_THREAD_SAFETY_ANALYSIS {
                AssertLockHeld(cs);
                sigSharesRequested.Erase(k);
            });
            it = nodeStates.erase(it);
        } else {
            ++it;
        }
    }
}

void CSigSharesManager::MarkAsBanned(NodeId nodeId)
{
    if (nodeId == -1) {
        return;
    }

    LOCK(cs);
    auto it = nodeStates.find(nodeId);
    if (it == nodeStates.end()) {
        return;
    }

    auto& nodeState = it->second;
    // Whatever we requested from him, let's request it from someone else now
    // TODO: remove NO_THREAD_SAFETY_ANALYSIS
    // using here template ForEach makes impossible to use lock annotation
    nodeState.requestedSigShares.ForEach([this](const SigShareKey& k, int64_t) NO_THREAD_SAFETY_ANALYSIS {
        AssertLockHeld(cs);
        sigSharesRequested.Erase(k);
    });
    nodeState.requestedSigShares.Clear();
    nodeState.pendingIncomingSigShares.Clear();
    nodeState.deferredSigShares.Clear();
    nodeState.banned = true;
}

std::vector<PendingSignatureData> CSigSharesManager::DispatchPendingSigns()
{
    // Swap out entire vector to avoid lock thrashing
    std::vector<PendingSignatureData> signs;

    LOCK(cs_pendingSigns);
    signs.swap(pendingSigns);

    return signs;
}

std::vector<OptimisticRecovery> CSigSharesManager::DispatchOptimisticRecoveries()
{
    if (!m_optimistic_recoveries_queued.exchange(false)) return {};
    LOCK(cs);
    return std::exchange(m_optimistic_recoveries, {});
}

std::shared_ptr<CRecoveredSig> CSigSharesManager::RecoverOptimistically(const OptimisticRecovery& work)
{
    const auto& quorum{*work.quorum};
    const auto& session{work.unverified.front().second};
    const bool already_recovered{sigman.HasRecoveredSigForSigning(quorum.params.type, session.getId(), session.getMsgHash())};

    std::shared_ptr<CRecoveredSig> rs;
    if (!already_recovered) {
        const size_t threshold{static_cast<size_t>(quorum.params.threshold)};
        std::vector<CBLSSignature> sigs;
        std::vector<CBLSId> ids;
        const auto add{[&](const CSigShare& sigShare) {
            if (sigs.size() == threshold) return;
            sigs.emplace_back(sigShare.sigShare.Get());
            ids.emplace_back(quorum.members[sigShare.getQuorumMember()]->proTxHash);
        }};
        for (const auto& sigShare : work.verified) add(sigShare);
        for (const auto& [_, sigShare] : work.unverified) add(sigShare);

        CBLSSignature recovered;
        if (recovered.Recover(sigs, ids)) {
            rs = std::make_shared<CRecoveredSig>(quorum.params.type, quorum.qc->quorumHash, session.getId(),
                                                 session.getMsgHash(), recovered);
            if (!recovered.VerifyInsecure(quorum.qc->quorumPublicKey, rs->buildSignHash().Get())) rs = nullptr;
        }
    }

    LOCK(cs);
    --m_optimistic_recoveries_in_flight;
    if (rs || already_recovered) return rs;

    LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- recovered signature is invalid, verifying %d sig shares. signHash=%s\n",
             __func__, work.unverified.size(), session.GetSignHash().ToString());
    for (const auto& [nodeId, sigShare] : work.unverified) {
        // These shares were admitted under the caps before, so they are not checked against them again.
        if (const auto it{nodeStates.find(nodeId)}; it != nodeStates.end() && !it->second.banned) {
            it->second.pendingIncomingSigShares.Add(sigShare.GetKey(), sigShare);
        }
    }
    return nullptr;
}

std::shared_ptr<CRecoveredSig> CSigSharesManager::SignAndProcessSingleShare(PendingSignatureData work)
{
    // Our shares go to their recovery members once no sign request is left, so that the shares of one burst share
    // the messages they would have shared after waiting for the send interval.
    const struct SignFinished {
        CSigSharesManager& self;
        ~SignFinished()
        {
            if (--self.m_signs_unfinished == 0 && self.m_own_share_unsent) self.m_send_wakeup.Notify();
        }
    } finished{*this};

    auto opt_sigShare = CreateSigShare(*work.quorum, work.id, work.msgHash);

    if (opt_sigShare.has_value() && opt_sigShare->sigShare.Get().IsValid()) {
        auto& sigShare = *opt_sigShare;
        auto rs = ProcessSigShare(sigShare, work.quorum);

        if (IsAllMembersConnectedEnabled(work.quorum->params.type, m_sporkman)) {
            const uint256 signHash{sigShare.GetSignHash()};
            LOCK(cs);
            if (!m_session_table.SetOwnShare(signHash, CSignedSession{std::move(sigShare), work.quorum})) {
                LogPrint(BCLog::LLMQ_SIGS, /* Continued */
                         "CSigSharesManager::%s -- signing session ended, not pushing own sigShare. signHash=%s\n",
                         __func__, signHash.ToString());
            } else {
                m_own_share_unsent = true;
            }
        }
        return rs;
    }
    return nullptr;
}

void CSigSharesManager::AsyncSign(CQuorumCPtr quorum, const uint256& id, const uint256& msgHash)
{
    {
        LOCK(cs_pendingSigns);
        pendingSigns.emplace_back(std::move(quorum), id, msgHash);
        ++m_signs_unfinished;
    }
    m_dispatch_wakeup.Notify();
}

std::optional<CSigShare> CSigSharesManager::CreateSigShareForSingleMember(const CQuorum& quorum, const uint256& id, const uint256& msgHash) const
{
    cxxtimer::Timer t(true);
    auto activeMasterNodeProTxHash = m_mn_activeman.GetProTxHash();

    int memberIdx = quorum.GetMemberIndex(activeMasterNodeProTxHash);
    if (memberIdx == -1) {
        // this should really not happen (IsValidMember gave true)
        return std::nullopt;
    }

    CSigShare sigShare(quorum.params.type, quorum.qc->quorumHash, id, msgHash, static_cast<uint16_t>(memberIdx), {});
    uint256 signHash = sigShare.buildSignHash().Get();

    // TODO: This one should be SIGN by QUORUM key, not by OPERATOR key
    // see TODO in CDKGSession::FinalizeSingleCommitment for details
    sigShare.sigShare.Set(m_mn_activeman.Sign(signHash));

    if (!sigShare.sigShare.Get().IsValid()) {
        LogPrintf("CSigSharesManager::%s -- failed to sign sigShare. signHash=%s, id=%s, msgHash=%s, time=%s\n",
                  __func__, signHash.ToString(), sigShare.getId().ToString(), sigShare.getMsgHash().ToString(),
                  t.count());
        return std::nullopt;
    }

    sigShare.UpdateKey();

    LogPrint(BCLog::LLMQ_SIGS,
             "CSigSharesManager::%s -- created sigShare. signHash=%s, id=%s, msgHash=%s, llmqType=%d, quorum=%s, "
             "time=%s\n",
             __func__, signHash.ToString(), sigShare.getId().ToString(), sigShare.getMsgHash().ToString(),
             std23::to_underlying(quorum.params.type), quorum.qc->quorumHash.ToString(), t.count());

    return sigShare;
}

std::optional<CSigShare> CSigSharesManager::CreateSigShare(const CQuorum& quorum, const uint256& id, const uint256& msgHash) const
{
    auto activeMasterNodeProTxHash = m_mn_activeman.GetProTxHash();

    if (!quorum.IsValidMember(activeMasterNodeProTxHash)) {
        return std::nullopt;
    }

    if (quorum.params.is_single_member()) {
        return CreateSigShareForSingleMember(quorum, id, msgHash);
    }
    cxxtimer::Timer t(true);
    const CBLSSecretKey& skShare = quorum.GetSkShare();
    if (!skShare.IsValid()) {
        LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- we don't have our skShare for quorum %s\n", __func__, quorum.qc->quorumHash.ToString());
        return std::nullopt;
    }

    int memberIdx = quorum.GetMemberIndex(activeMasterNodeProTxHash);
    if (memberIdx == -1) {
        // this should really not happen (IsValidMember gave true)
        return std::nullopt;
    }

    CSigShare sigShare(quorum.params.type, quorum.qc->quorumHash, id, msgHash, static_cast<uint16_t>(memberIdx), {});
    uint256 signHash = sigShare.buildSignHash().Get();

    sigShare.sigShare.Set(skShare.Sign(signHash));
    if (!sigShare.sigShare.Get().IsValid()) {
        LogPrintf("CSigSharesManager::%s -- failed to sign sigShare. signHash=%s, id=%s, msgHash=%s, time=%s\n", __func__,
                  signHash.ToString(), sigShare.getId().ToString(), sigShare.getMsgHash().ToString(), t.count());
        return std::nullopt;
    }

    sigShare.UpdateKey();

    LogPrint(BCLog::LLMQ_SIGS, "CSigSharesManager::%s -- created sigShare. signHash=%s, id=%s, msgHash=%s, llmqType=%d, quorum=%s, time=%s\n", __func__,
              signHash.ToString(), sigShare.getId().ToString(), sigShare.getMsgHash().ToString(), std23::to_underlying(quorum.params.type), quorum.qc->quorumHash.ToString(), t.count());

    return sigShare;
}

// causes all known sigShares to be re-announced
void CSigSharesManager::ForceReAnnouncement(const CQuorum& quorum, Consensus::LLMQType llmqType, const uint256& id, const uint256& msgHash)
{
    if (IsAllMembersConnectedEnabled(llmqType, m_sporkman)) {
        return;
    }

    LOCK(cs);
    auto signHash = SignHash(llmqType, quorum.qc->quorumHash, id, msgHash).Get();
    if (const auto *const sigs = sigShares.GetAllForSignHash(signHash)) {
        for (const auto& [quorumMemberIndex, _] : *sigs) {
            // re-announce every sigshare to every node
            sigSharesQueuedToAnnounce.Add(std::make_pair(signHash, quorumMemberIndex), true);
        }
    }
    for (auto& [_, nodeState] : nodeStates) {
        auto* session = nodeState.GetSessionBySignHash(signHash);
        if (session == nullptr) {
            continue;
        }
        // pretend that the other node doesn't know about any shares so that we re-announce everything
        session->knows.SetAll(false);
        // we need to use a new session id as we don't know if the other node has run into a timeout already
        session->sendSessionId = UNINITIALIZED_SESSION_ID;
    }
}

RecoveredSigResult CSigSharesManager::HandleNewRecoveredSig(const llmq::CRecoveredSig& recoveredSig)
{
    auto signHash = recoveredSig.buildSignHash().Get();
    LOCK(cs);
    RemoveSigSharesForSession(signHash);
    return std::monostate{};
}
} // namespace llmq
