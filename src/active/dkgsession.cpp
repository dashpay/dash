// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <active/dkgsession.h>

#include <active/masternode.h>
#include <evo/deterministicmns.h>
#include <llmq/blockprocessor.h>
#include <llmq/commitment.h>
#include <llmq/debug.h>
#include <llmq/dkgsessionmgr.h>
#include <llmq/utils.h>
#include <masternode/meta.h>
#include <util/helpers.h>

#include <chain.h>
#include <deploymentstatus.h>
#include <hash.h>
#include <validation.h>

#include <bls/bls.h>
#include <bls/bls_ies.h>
#include <bls/bls_worker.h>
#include <bls/scheme.h>
#include <cxxtimer.hpp>
#include <evo/dmnstate.h>
#include <gsl/pointers.h>
#include <llmq/dkgmessages.h>
#include <llmq/dkgsession.h>
#include <llmq/params.h>
#include <logging.h>
#include <net.h>
#include <node/protocol_version.h>
#include <protocol.h>
#include <random.h>
#include <saltedhasher.h>
#include <span.h>
#include <spork.h>
#include <sync.h>
#include <uint256.h>

#include <algorithm>
#include <array>
#include <assert.h>
#include <atomic>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <ranges>
#include <set>
#include <stdint.h>
#include <string>
#include <tuple>
#include <unordered_map>

namespace llmq {
class CQuorumSnapshotManager;
} // namespace llmq

namespace llmq {
namespace {
constexpr int SIGNING_HISTORY_MIN_COMMITMENTS{6};
constexpr int SIGNING_HISTORY_RECENT_UNSIGNED_WARNING{2};

std::optional<int> SigningHistoryCutoff(const CDeterministicMNList& mn_list, const uint256& proTxHash)
{
    const auto dmn = mn_list.GetMN(proTxHash);
    if (!dmn) {
        return std::nullopt;
    }
    return std::max(dmn->pdmnState->nRegisteredHeight, dmn->pdmnState->nPoSeRevivedHeight);
}

//! The records of proTxHash that count: those of quorums based after its registration or last revival
std::vector<SigningRecord> CountedSigningRecords(const SigningRecords& records, const CDeterministicMNList& mn_list,
                                                 const uint256& proTxHash)
{
    auto it = records.find(proTxHash);
    const auto cutoff = SigningHistoryCutoff(mn_list, proTxHash);
    if (it == records.end() || !cutoff) {
        return {};
    }
    std::vector<SigningRecord> ret;
    std::ranges::copy_if(it->second, std::back_inserter(ret),
                         [&](const SigningRecord& record) { return record.quorum_height > *cutoff; });
    return ret;
}

std::pair<int, int> CountRecords(const std::vector<SigningRecord>& records)
{
    const auto signed_count = std::ranges::count_if(records, &SigningRecord::signed_commitment);
    return {static_cast<int>(records.size()), static_cast<int>(signed_count)};
}
} // anonymous namespace

std::pair<int, int> CountSignedCommitments(const SigningRecords& records, const CDeterministicMNList& mn_list,
                                           const uint256& proTxHash)
{
    return CountRecords(CountedSigningRecords(records, mn_list, proTxHash));
}

bool HasInsufficientSigningHistory(int valid, int signed_count)
{
    return valid >= SIGNING_HISTORY_MIN_COMMITMENTS && 4 * signed_count <= valid;
}

Uint256HashMap<std::pair<int, int>> SelectSigningHistoryVotes(const SigningRecords& records,
                                                              const CDeterministicMNList& mn_list,
                                                              const std::vector<uint256>& candidates, size_t min_size)
{
    Uint256HashMap<std::pair<int, int>> votes;
    for (const auto& proTxHash : candidates) {
        if (const auto counts = CountSignedCommitments(records, mn_list, proTxHash);
            HasInsufficientSigningHistory(counts.first, counts.second)) {
            votes.emplace(proTxHash, counts);
        }
    }
    if (!votes.empty() && candidates.size() - votes.size() < min_size) {
        LogPrint(BCLog::LLMQ_DKG,
                 "%s -- dropping %d signing-history votes: they would leave %d of %d members, below minSize %d\n",
                 __func__, votes.size(), candidates.size() - votes.size(), candidates.size(), min_size);
        votes.clear();
    }
    return votes;
}

SigningHistorySummary SummarizeSigningHistory(const SigningRecords& records, const CDeterministicMNList& mn_list,
                                              const uint256& proTxHash, int expiring_until_height)
{
    const auto counted = CountedSigningRecords(records, mn_list, proTxHash);

    SigningHistorySummary ret;
    ret.cutoff_height = SigningHistoryCutoff(mn_list, proTxHash).value_or(-1);
    std::tie(ret.valid, ret.signed_count) = CountRecords(counted);
    ret.voted_bad = HasInsufficientSigningHistory(ret.valid, ret.signed_count);

    // Quorums of different types share base heights, so there is no order among records of the same height:
    // count only the unsigned records strictly after the most recent signed one
    std::optional<int> last_signed_height;
    for (const auto& record : counted) {
        if (record.signed_commitment) {
            last_signed_height = std::max(last_signed_height.value_or(record.quorum_height), record.quorum_height);
        }
    }
    ret.recent_unsigned = static_cast<int>(std::ranges::count_if(counted, [&](const SigningRecord& record) {
        return !record.signed_commitment && (!last_signed_height || record.quorum_height > *last_signed_height);
    }));

    // The window slides, so expiring signed records can push the history over the threshold, alone or together
    // with one more unsigned commitment. Old signed records may leave before old unsigned ones, so check after each
    // quorum height leaves, not only at the end.
    std::map<int, std::pair<int, int>> expiring; // quorum height -> valid, signed
    for (const auto& record : counted) {
        if (record.quorum_height <= expiring_until_height) {
            auto& [valid, signed_count] = expiring[record.quorum_height];
            ++valid;
            signed_count += record.signed_commitment;
        }
    }
    int remaining_valid{ret.valid}, remaining_signed{ret.signed_count};
    ret.one_miss_from_voted_bad = HasInsufficientSigningHistory(remaining_valid + 1, remaining_signed);
    for (const auto& [height, counts] : expiring) {
        remaining_valid -= counts.first;
        remaining_signed -= counts.second;
        ret.voted_bad_after_expiry |= HasInsufficientSigningHistory(remaining_valid, remaining_signed);
        ret.one_miss_from_voted_bad |= HasInsufficientSigningHistory(remaining_valid + 1, remaining_signed);
    }
    ret.one_miss_from_voted_bad &= !ret.voted_bad;
    return ret;
}

bool IsSigningHistoryAtRisk(const SigningHistorySummary& summary)
{
    if (summary.voted_bad) {
        return false;
    }
    return summary.voted_bad_after_expiry || summary.one_miss_from_voted_bad ||
           summary.recent_unsigned >= SIGNING_HISTORY_RECENT_UNSIGNED_WARNING ||
           (summary.valid >= SIGNING_HISTORY_MIN_COMMITMENTS && 2 * summary.signed_count < summary.valid);
}

int SigningHistoryExpiringUntil(int gathering_height)
{
    return gathering_height - SIGNING_HISTORY_WINDOW + SIGNING_HISTORY_EXPIRY_LOOKAHEAD;
}

template <typename Curve>
ActiveDKGSession<Curve>::ActiveDKGSession(CBLSWorker& bls_worker, CDeterministicMNManager& dmnman,
                                          CDKGDebugManager& dkgdbgman, CDKGSessionManager& qdkgsman,
                                          CMasternodeMetaMan& mn_metaman, const CQuorumBlockProcessor& qblockman,
                                          CQuorumSnapshotManager& qsnapman, const CActiveMasternodeManager& mn_activeman,
                                          const ChainstateManager& chainman, const CSporkManager& sporkman,
                                          const CBlockIndex* base_block_index, const Consensus::LLMQParams& llmq_params,
                                          const uint256& pro_tx_hash, int quorum_index) :
    Base(bls_worker, dmnman, dkgdbgman, qdkgsman, qsnapman, chainman, base_block_index, llmq_params, pro_tx_hash,
         quorum_index),
    m_mn_metaman{mn_metaman},
    m_qblockman{qblockman},
    m_mn_activeman{mn_activeman},
    m_sporkman{sporkman}
{
}

template <typename Curve>
ActiveDKGSession<Curve>::~ActiveDKGSession() = default;

template <typename Curve>
std::optional<typename ActiveDKGSession<Curve>::Contribution> ActiveDKGSession<Curve>::Contribute()
{
    if (!AreWeMember()) {
        return std::nullopt;
    }

    assert(params.threshold > 1); // we should not get there with single-node-quorums

    CDKGLogger logger(*this, __func__, __LINE__);

    cxxtimer::Timer t1(true);
    logger.Batch("generating contributions");
    if (ShouldSimulateError(DKGError::type::CONTRIBUTION_CLONE)) {
        // Derive the contribution from the quorum alone, so every member simulating this deals the same
        // contribution, as if it had copied another member's
        logger.Batch("dealing a cloned contribution");
        std::vector<SecretKey> svec(params.threshold);
        vvecContribution = std::make_shared<std::vector<PublicKey>>();
        for (const auto i : util::irange(svec.size())) {
            uint256 seed{::SerializeHash(std::make_pair(m_quorum_base_block_index->GetBlockHash(), static_cast<uint32_t>(i)))};
            *seed.begin() = 0; // keep it below the group order
            svec[i] = SecretKey{Span{seed}};
            vvecContribution->emplace_back(svec[i].GetPublicKey());
        }
        m_sk_contributions.resize(memberIds.size());
        for (const auto i : util::irange(memberIds.size())) {
            m_sk_contributions[i].SecretKeyShare(svec, memberIds[i]);
        }
    } else if (!blsWorker.GenerateContributions(params.threshold, memberIds, vvecContribution, m_sk_contributions)) {
        // this should never happen actually
        logger.Batch("GenerateContributions failed");
        return std::nullopt;
    }
    logger.Batch("generated contributions. time=%d", t1.count());
    logger.Flush();

    return SendContributions();
}

template <typename Curve>
std::optional<typename ActiveDKGSession<Curve>::Contribution> ActiveDKGSession<Curve>::SendContributions()
{
    CDKGLogger logger(*this, __func__, __LINE__);

    assert(AreWeMember());

    logger.Batch("sending contributions");

    if (ShouldSimulateError(DKGError::type::CONTRIBUTION_OMIT)) {
        logger.Batch("omitting");
        return std::nullopt;
    }

    Contribution qc;
    qc.llmqType = params.type;
    qc.quorumHash = m_quorum_base_block_index->GetBlockHash();
    qc.proTxHash = myProTxHash;
    qc.vvec = vvecContribution;

    cxxtimer::Timer t1(true);
    qc.contributions = std::make_shared<CBLSIESMultiRecipientObjects<SecretKey>>();
    qc.contributions->InitEncrypt(members.size());

    for (const auto i : util::irange(members.size())) {
        const auto& m = members[i];
        SecretKey skContrib = m_sk_contributions[i];

        if (i != myIdx && ShouldSimulateError(DKGError::type::CONTRIBUTION_LIE)) {
            logger.Batch("lying for %s", m->dmn->proTxHash.ToString());
            skContrib.MakeNewKey();
        }

        if (i != myIdx && ShouldSimulateError(DKGError::type::CONTRIBUTION_INVALID)) {
            // Deliver a share that decrypts to an all-zero (structurally invalid)
            // CBLSSecretKey on the recipient. Used to exercise the DKG intake's
            // handling of a peer-supplied invalid contribution share.
            logger.Batch("sending invalid (zero) share to %s", m->dmn->proTxHash.ToString());
            skContrib = SecretKey{};
        }

        if (!qc.contributions->Encrypt(i, m->dmn->pdmnState->pubKeyOperator.Get(), skContrib)) {
            logger.Batch("failed to encrypt contribution for %s", m->dmn->proTxHash.ToString());
            return std::nullopt;
        }
    }

    logger.Batch("encrypted contributions. time=%d", t1.count());

    qc.sig = m_mn_activeman.Sign(qc.GetSignHash());

    logger.Flush();

    dkgDebugManager.UpdateLocalSessionStatus(params.type, quorumIndex, [&](CDKGDebugSessionStatus& status) {
        status.statusBits.sentContributions = true;
        return true;
    });

    return qc;
}

// Verifies all pending secret key contributions in batches, each checked against its verification vector
// See CBLSWorker::VerifyContributionShares for more details.
template <typename Curve>
void ActiveDKGSession<Curve>::VerifyPendingContributions()
{
    AssertLockHeld(cs_pending);

    CDKGLogger logger(*this, __func__, __LINE__);

    cxxtimer::Timer t1(true);

    if (pendingContributionVerifications.empty()) {
        return;
    }

    std::vector<size_t> memberIndexes;
    std::vector<VerificationVectorPtr> vvecs;
    std::vector<SecretKey> skContributions;

    for (const auto& idx : pendingContributionVerifications) {
        const auto& m = members[idx];
        if (m->bad || m->weComplain) {
            continue;
        }
        memberIndexes.emplace_back(idx);
        vvecs.emplace_back(receivedVvecs[idx]);
        skContributions.emplace_back(receivedSkContributions[idx]);
        // Write here to definitely store one contribution for each member no matter if
        // our share is valid or not, could be that others are still correct
        dkgManager.WriteEncryptedContributions(params.type, m_quorum_base_block_index, m->dmn->proTxHash, *vecEncryptedContributions[idx]);
    }

    // Defence in depth: every pending member may have been marked bad (e.g. a
    // double contribution) after it was enqueued, which the pre-filter check
    // above cannot catch. AsyncVerifyContributionShares guards empty input too,
    // but keep the call site correct on its own terms - this path terminated the
    // node before that guard existed.
    if (memberIndexes.empty()) {
        logger.Batch("all %d pending contributions were from bad or complained-about members, nothing to verify", pendingContributionVerifications.size());
        pendingContributionVerifications.clear();
        return;
    }

    auto result = blsWorker.VerifyContributionShares(myId, vvecs, skContributions, /*parallel=*/true,
                                                     /*aggregated=*/true);
    if (result.size() != memberIndexes.size()) {
        logger.Batch("VerifyContributionShares returned result of size %d but size %d was expected, something is wrong", result.size(), memberIndexes.size());
        return;
    }

    for (const auto i : util::irange(memberIndexes.size())) {
        if (!result[i]) {
            const auto& m = members[memberIndexes[i]];
            logger.Batch("invalid contribution from %s. will complain later", m->dmn->proTxHash.ToString());
            m->weComplain = true;
            dkgDebugManager.UpdateLocalMemberStatus(params.type, quorumIndex, m->idx, [&](CDKGDebugMemberStatus& status) {
                status.statusBits.weComplain = true;
                return true;
            });
        } else {
            size_t memberIdx = memberIndexes[i];
            dkgManager.WriteVerifiedSkContribution(params.type, m_quorum_base_block_index, members[memberIdx]->dmn->proTxHash, skContributions[i]);
        }
    }

    logger.Batch("verified %d pending contributions. time=%d", pendingContributionVerifications.size(), t1.count());
    pendingContributionVerifications.clear();
}

template <typename Curve>
std::optional<typename ActiveDKGSession<Curve>::Complaint> ActiveDKGSession<Curve>::VerifyAndComplain(CConnman& connman)
{
    if (!AreWeMember()) {
        return std::nullopt;
    }

    {
        LOCK(cs_pending);
        VerifyPendingContributions();
    }

    CDKGLogger logger(*this, __func__, __LINE__);

    // we check all members if they sent us their contributions
    // we consider members as bad if they missed to send anything or if they sent multiple
    // in both cases we won't give them a second chance as they might be either down, buggy or an adversary
    // we assume that such a participant will be marked as bad by the whole network in most cases,
    // as propagation will ensure that all nodes see the same vvecs/contributions. In case nodes come to
    // different conclusions, the aggregation phase will handle this (most voted quorum key wins).

    cxxtimer::Timer t1(true);

    for (const auto& m : members) {
        if (m->bad) {
            continue;
        }
        if (m->contributions.empty()) {
            logger.Batch("%s did not send any contribution", m->dmn->proTxHash.ToString());
            MarkBadMember(m->idx);
            continue;
        }
    }

    logger.Batch("verified contributions. time=%d", t1.count());
    logger.Flush();

    VerifyConnectionAndMinProtoVersions(connman);

    return SendComplaint();
}

template <typename Curve>
void ActiveDKGSession<Curve>::VerifyConnectionAndMinProtoVersions(CConnman& connman) const
{
    assert(m_mn_metaman.IsValid());

    if (!IsQuorumPoseEnabled(params.type, m_sporkman)) {
        return;
    }

    CDKGLogger logger(*this, __func__, __LINE__);

    struct PeerInfo {
        int version{0};
        // Only masternode connections are judged: block-relay-only connections always advertise
        // relay=0, and one connection that provides a service is enough.
        bool has_mn_connection{false};
        bool relays_txs{false};
        bool serves_compact_filters{false};
    };
    Uint256HashMap<PeerInfo> peerInfo;
    connman.ForEachNode([&](const CNode* pnode) {
        auto verifiedProRegTxHash = pnode->GetVerifiedProRegTxHash();
        if (verifiedProRegTxHash.IsNull()) {
            return;
        }
        auto [it, inserted] = peerInfo.try_emplace(verifiedProRegTxHash);
        if (inserted) it->second.version = pnode->nVersion;
        if (pnode->m_masternode_connection) {
            it->second.has_mn_connection = true;
            it->second.relays_txs |= pnode->m_version_relay_txs;
            it->second.serves_compact_filters |= (pnode->m_version_services & NODE_COMPACT_FILTERS) != 0;
        }
    });

    const int base_height{m_quorum_base_block_index->nHeight};
    const int gathering_height{base_height - base_height % params.dkgInterval};
    const auto signing_records = m_qblockman.GetSigningRecords(m_quorum_base_block_index->GetAncestor(gathering_height),
                                                               SIGNING_HISTORY_WINDOW);
    if (!signing_records) {
        LogPrint(BCLog::LLMQ_DKG, "ActiveDKGSession::%s -- signing history unavailable, skipping signing-history check\n", __func__);
    }
    // Members of a rotated quorum keep the state they had when their quarter was built
    const auto mn_list = m_dmnman.GetListForBlock(m_quorum_base_block_index);
    if (signing_records) {
        // Other members only see our history once they vote us bad; tell the operator before that
        const auto own = SummarizeSigningHistory(*signing_records, mn_list, myProTxHash,
                                                 SigningHistoryExpiringUntil(gathering_height));
        if (own.voted_bad) {
            LogPrintf("WARNING: this masternode signed only %d of the %d recent commitments it was a valid " /* Continued */
                      "member of; other members vote it bad, which can lead to PoSe penalties and a ban\n",
                      own.signed_count, own.valid);
        } else if (IsSigningHistoryAtRisk(own)) {
            LogPrintf("WARNING: this masternode signed only %d of the %d recent commitments it was a valid " /* Continued */
                      "member of, %d unsigned since its last signed one; check its DKG participation " /* Continued */
                      "(see `masternode status`)\n",
                      own.signed_count, own.valid, own.recent_unsigned);
        }
    }

    bool fShouldAllMembersBeConnected = IsAllMembersConnectedEnabled(params.type, m_sporkman);
    for (const auto& m : members) {
        if (m->dmn->proTxHash == myProTxHash) {
            continue;
        }
        if (auto it = peerInfo.find(m->dmn->proTxHash); it == peerInfo.end()) {
            m->badConnection = fShouldAllMembersBeConnected;
            if (m->badConnection) {
                logger.Batch("%s is not connected to us, badConnection=1", m->dmn->proTxHash.ToString());
            }
        } else if (it->second.version < MIN_MASTERNODE_PROTO_VERSION) {
            m->badConnection = true;
            logger.Batch("%s does not have min proto version %d (has %d)", m->dmn->proTxHash.ToString(),
                         MIN_MASTERNODE_PROTO_VERSION, it->second.version);
        } else if (it->second.has_mn_connection && !it->second.relays_txs) {
            // A masternode signs InstantSend locks only for transactions in its own mempool
            m->badConnection = true;
            logger.Batch("%s does not relay transactions", m->dmn->proTxHash.ToString());
        } else if (it->second.has_mn_connection && !it->second.serves_compact_filters) {
            m->badConnection = true;
            logger.Batch("%s does not serve compact block filters", m->dmn->proTxHash.ToString());
        }
        if (m_mn_metaman.OutboundFailedTooManyTimes(m->dmn->proTxHash)) {
            m->badConnection = true;
            logger.Batch("%s failed to connect to it too many times", m->dmn->proTxHash.ToString());
        }
        if (m_mn_metaman.IsPlatformBanned(m->dmn->proTxHash)) {
            m->badConnection = true;
            logger.Batch("%s is Platform PoSe banned", m->dmn->proTxHash.ToString());
        }
    }

    if (!signing_records) {
        return;
    }
    std::vector<uint256> candidates;
    for (const auto& m : members) {
        if (!m->bad && !m->badConnection) {
            candidates.emplace_back(m->dmn->proTxHash);
        }
    }
    const auto history_votes = SelectSigningHistoryVotes(*signing_records, mn_list, candidates,
                                                         static_cast<size_t>(params.minSize));
    for (const auto& m : members) {
        if (m->dmn->proTxHash == myProTxHash) {
            continue;
        }
        if (const auto it = history_votes.find(m->dmn->proTxHash); it != history_votes.end()) {
            const auto [valid, signed_count] = it->second;
            m->badConnection = true;
            logger.Batch("%s signed only %d of the %d recent commitments it was a valid member of",
                         m->dmn->proTxHash.ToString(), signed_count, valid);
        }
    }
}

template <typename Curve>
std::optional<typename ActiveDKGSession<Curve>::Complaint> ActiveDKGSession<Curve>::SendComplaint()
{
    CDKGLogger logger(*this, __func__, __LINE__);

    assert(AreWeMember());

    Complaint qc(params);
    qc.llmqType = params.type;
    qc.quorumHash = m_quorum_base_block_index->GetBlockHash();
    qc.proTxHash = myProTxHash;

    int badCount = 0;
    int complaintCount = 0;
    for (const auto i : util::irange(members.size())) {
        const auto& m = members[i];
        if (m->bad || m->badConnection) {
            qc.badMembers[i] = true;
            badCount++;
        }
        // A badConnection vote (bad connection, or now too little signing history) does not
        // cancel a complaint about an invalid share. If the bad votes stay below
        // dkgBadVotesThreshold the dealer remains a valid member, and only a complaint makes
        // it justify, which is what lets us build our secret share and sign the commitment.
        // Receivers count the two bitsets independently, so a member may appear in both.
        if (!m->bad && m->weComplain) {
            qc.complainForMembers[i] = true;
            complaintCount++;
        }
    }

    if (badCount == 0 && complaintCount == 0) {
        return std::nullopt;
    }

    logger.Batch("sending complaint. badCount=%d, complaintCount=%d", badCount, complaintCount);

    qc.sig = m_mn_activeman.Sign(qc.GetSignHash());

    logger.Flush();

    dkgDebugManager.UpdateLocalSessionStatus(params.type, quorumIndex, [&](CDKGDebugSessionStatus& status) {
        status.statusBits.sentComplaint = true;
        return true;
    });

    return qc;
}

template <typename Curve>
std::optional<typename ActiveDKGSession<Curve>::Justification> ActiveDKGSession<Curve>::VerifyAndJustify()
{
    if (!AreWeMember()) {
        return std::nullopt;
    }

    CDKGLogger logger(*this, __func__, __LINE__);

    Uint256HashSet justifyFor;

    for (const auto& m : members) {
        if (m->bad) {
            continue;
        }
        if (m->badMemberVotes.size() >= static_cast<size_t>(params.dkgBadVotesThreshold)) {
            logger.Batch("%s marked as bad as %d other members voted for this", m->dmn->proTxHash.ToString(), m->badMemberVotes.size());
            MarkBadMember(m->idx);
            continue;
        }
        if (m->complaints.empty()) {
            continue;
        }
        if (m->complaints.size() != 1) {
            logger.Batch("%s sent multiple complaints", m->dmn->proTxHash.ToString());
            MarkBadMember(m->idx);
            continue;
        }

        LOCK(invCs);
        if (const auto& qc = complaints.at(*m->complaints.begin());
                qc.complainForMembers[*myIdx]) {
            justifyFor.emplace(qc.proTxHash);
        }
    }

    logger.Flush();
    if (justifyFor.empty()) {
        return std::nullopt;
    }
    return SendJustification(justifyFor);
}

template <typename Curve>
std::optional<typename ActiveDKGSession<Curve>::Justification> ActiveDKGSession<Curve>::SendJustification(
    const Uint256HashSet& forMembers)
{
    CDKGLogger logger(*this, __func__, __LINE__);

    assert(AreWeMember());

    logger.Batch("sending justification for %d members", forMembers.size());

    Justification qj;
    qj.llmqType = params.type;
    qj.quorumHash = m_quorum_base_block_index->GetBlockHash();
    qj.proTxHash = myProTxHash;
    qj.contributions.reserve(forMembers.size());

    for (const uint32_t i : util::irange(members.size())) {
        const auto& m = members[i];
        if (forMembers.count(m->dmn->proTxHash) == 0) {
            continue;
        }
        logger.Batch("justifying for %s", m->dmn->proTxHash.ToString());

        SecretKey skContribution = m_sk_contributions[i];

        if (i != myIdx && ShouldSimulateError(DKGError::type::JUSTIFY_LIE)) {
            logger.Batch("lying for %s", m->dmn->proTxHash.ToString());
            skContribution.MakeNewKey();
        }

        qj.contributions.emplace_back(typename Justification::Contribution{i, skContribution});
    }

    if (ShouldSimulateError(DKGError::type::JUSTIFY_OMIT)) {
        logger.Batch("omitting");
        return std::nullopt;
    }

    qj.sig = m_mn_activeman.Sign(qj.GetSignHash());

    logger.Flush();

    dkgDebugManager.UpdateLocalSessionStatus(params.type, quorumIndex, [&](CDKGDebugSessionStatus& status) {
        status.statusBits.sentJustification = true;
        return true;
    });

    return qj;
}

template <typename Curve>
std::optional<typename ActiveDKGSession<Curve>::PrematureCommitment> ActiveDKGSession<Curve>::VerifyAndCommit()
{
    if (!AreWeMember()) {
        return std::nullopt;
    }

    CDKGLogger logger(*this, __func__, __LINE__);

    std::vector<size_t> badMembers;
    badMembers.reserve(members.size());
    std::vector<size_t> openComplaintMembers;
    openComplaintMembers.reserve(members.size());

    for (const auto& m : members) {
        if (m->bad) {
            badMembers.emplace_back(m->idx);
            continue;
        }
        const bool has_valid_open_complaint = std::any_of(m->complaintsFromOthers.begin(), m->complaintsFromOthers.end(),
                                                          [this](const uint256& complainer) {
                                                              const auto* cm = GetMember(complainer);
                                                              return cm != nullptr && !cm->bad;
                                                          });
        if (has_valid_open_complaint) {
            openComplaintMembers.emplace_back(m->idx);
        }
    }
    for (const auto idx : openComplaintMembers) {
        MarkBadMember(idx);
    }

    // A member can copy another member's whole contribution: every share verifies, but the duplicated
    // coefficients make the quorum verification vector impossible to build, so no commitment could be made.
    // The copy can't be told from the original, so drop both; members that agree on the remaining members
    // and hold the same contributions drop the same ones and still agree on the commitment.
    std::vector<size_t> remainingMembers;
    std::vector<VerificationVectorPtr> remainingVvecs;
    for (const auto& m : members) {
        if (!m->bad) {
            remainingMembers.emplace_back(m->idx);
            remainingVvecs.emplace_back(receivedVvecs[m->idx]);
        }
    }
    std::vector<size_t> sharedCoefficientMembers;
    for (const auto i : BLSCurveWorker<Curve>::FindVerificationVectorsWithSharedCoefficients(remainingVvecs)) {
        MarkBadMember(remainingMembers[i]);
        sharedCoefficientMembers.emplace_back(remainingMembers[i]);
    }

    if (!badMembers.empty() || !openComplaintMembers.empty() || !sharedCoefficientMembers.empty()) {
        logger.Batch("verification result:");
    }
    if (!badMembers.empty()) {
        logger.Batch("  members previously determined as bad:");
        for (const auto& idx : badMembers) {
            logger.Batch("    %s", members[idx]->dmn->proTxHash.ToString());
        }
    }
    if (!openComplaintMembers.empty()) {
        logger.Batch("  members with open complaints and now marked as bad:");
        for (const auto& idx : openComplaintMembers) {
            logger.Batch("    %s", members[idx]->dmn->proTxHash.ToString());
        }
    }
    if (!sharedCoefficientMembers.empty()) {
        logger.Batch("  members sharing verification vector coefficients and now marked as bad:");
        for (const auto& idx : sharedCoefficientMembers) {
            logger.Batch("    %s", members[idx]->dmn->proTxHash.ToString());
        }
    }

    logger.Flush();

    return SendCommitment();
}

template <typename Curve>
std::optional<typename ActiveDKGSession<Curve>::PrematureCommitment> ActiveDKGSession<Curve>::SendCommitment()
{
    CDKGLogger logger(*this, __func__, __LINE__);

    assert(AreWeMember());

    logger.Batch("sending commitment");

    PrematureCommitment qc(params);
    qc.llmqType = params.type;
    qc.quorumHash = m_quorum_base_block_index->GetBlockHash();
    qc.proTxHash = myProTxHash;

    for (const auto i : util::irange(members.size())) {
        const auto& m = members[i];
        if (!m->bad) {
            qc.validMembers[i] = true;
        }
    }

    if (qc.CountValidMembers() < params.minSize) {
        logger.Batch("not enough valid members. not sending commitment");
        return std::nullopt;
    }

    if (ShouldSimulateError(DKGError::type::COMMIT_OMIT) || ShouldSimulateError(DKGError::type::COMMIT_OMIT_ALL_TYPES)) {
        logger.Batch("omitting");
        return std::nullopt;
    }

    cxxtimer::Timer timerTotal(true);

    cxxtimer::Timer t1(true);
    std::vector<uint16_t> memberIndexes;
    std::vector<VerificationVectorPtr> vvecs;
    std::vector<SecretKey> skContributions;
    if (!dkgManager.GetVerifiedContributions(params.type, m_quorum_base_block_index, qc.validMembers, memberIndexes, vvecs, skContributions)) {
        logger.Batch("failed to get valid contributions");
        return std::nullopt;
    }

    VerificationVectorPtr vvec = cache.BuildQuorumVerificationVector(::SerializeHash(memberIndexes), vvecs);
    if (vvec == nullptr) {
        logger.Batch("failed to build quorum verification vector");
        return std::nullopt;
    }
    t1.stop();

    cxxtimer::Timer t2(true);
    SecretKey skShare = cache.AggregateSecretKeys(::SerializeHash(memberIndexes), skContributions);
    if (!skShare.IsValid()) {
        logger.Batch("failed to build own secret share");
        return std::nullopt;
    }
    t2.stop();

    logger.Batch("pubKeyShare=%s", skShare.GetPublicKey().ToString());

    cxxtimer::Timer t3(true);
    qc.quorumPublicKey = (*vvec)[0];
    qc.quorumVvecHash = ::SerializeHash(*vvec);

    int lieType = -1;
    if (ShouldSimulateError(DKGError::type::COMMIT_LIE)) {
        lieType = GetRand<int>(/*nMax=*/5);
        logger.Batch("lying on commitment. lieType=%d", lieType);
    }

    if (lieType == 0) {
        SecretKey k;
        k.MakeNewKey();
        qc.quorumPublicKey = k.GetPublicKey();
    } else if (lieType == 1) {
        (*qc.quorumVvecHash.begin())++;
    }

    uint256 commitmentHash = BuildCommitmentHash(qc.llmqType, qc.quorumHash, qc.validMembers, qc.quorumPublicKey,
                                                 qc.quorumVvecHash, BLSScheme::Basic);

    if (lieType == 2) {
        (*commitmentHash.begin())++;
    }

    qc.sig = m_mn_activeman.Sign(commitmentHash);
    qc.quorumSig = skShare.Sign(commitmentHash);

    if (lieType == 3) {
        auto buf = qc.sig.ToBytes();
        buf[5]++;
        qc.sig.SetBytes(buf);
    } else if (lieType == 4) {
        auto buf = qc.quorumSig.ToBytes();
        buf[5]++;
        qc.quorumSig.SetBytes(buf);
    }

    t3.stop();
    timerTotal.stop();

    logger.Batch("built premature commitment. time1=%d, time2=%d, time3=%d, totalTime=%d",
                    t1.count(), t2.count(), t3.count(), timerTotal.count());


    logger.Flush();

    dkgDebugManager.UpdateLocalSessionStatus(params.type, quorumIndex, [&](CDKGDebugSessionStatus& status) {
        status.statusBits.sentPrematureCommitment = true;
        return true;
    });

    return qc;
}

template <typename Curve>
std::vector<CFinalCommitment> ActiveDKGSession<Curve>::FinalizeCommitments()
{
    if (!AreWeMember()) {
        return {};
    }

    CDKGLogger logger(*this, __func__, __LINE__);

    using Key = std::vector<bool>;
    std::map<Key, std::vector<PrematureCommitment>> commitmentsMap;

    {
        LOCK(invCs);

        for (const auto& p : prematureCommitments) {
            const auto& qc = p.second;
            if (validCommitments.count(p.first) == 0) {
                continue;
            }

            // should have been verified before
            assert(qc.CountValidMembers() >= params.minSize);

            auto it = commitmentsMap.find(qc.validMembers);
            if (it == commitmentsMap.end()) {
                it = commitmentsMap.emplace(qc.validMembers, std::vector<PrematureCommitment>()).first;
            }

            it->second.emplace_back(qc);
        }
    }

    std::vector<CFinalCommitment> finalCommitments;
    for (const auto& p : commitmentsMap) {
        const auto& cvec = p.second;
        if (cvec.size() < static_cast<size_t>(params.minSize)) {
            // commitment was signed by a minority
            continue;
        }

        std::vector<CBLSId> signerIds;
        std::vector<Signature> thresholdSigs;

        const auto& first = cvec[0];

        CFinalCommitment fqc(params, first.quorumHash);
        fqc.validMembers = first.validMembers;
        fqc.quorumPublicKey = first.quorumPublicKey;
        fqc.quorumVvecHash = first.quorumVvecHash;

        const bool isQuorumRotationEnabled{
            IsQuorumRotationEnabled(m_chainman.GetConsensus(), params, m_quorum_base_block_index)};
        fqc.nVersion = CFinalCommitment::GetVersion(isQuorumRotationEnabled,
                                                    BLSSchemeAfter(m_quorum_base_block_index, m_chainman.GetConsensus()));
        fqc.quorumIndex = isQuorumRotationEnabled ? quorumIndex : 0;

        uint256 commitmentHash = BuildCommitmentHash(fqc.llmqType, fqc.quorumHash, fqc.validMembers,
                                                     fqc.quorumPublicKey, fqc.quorumVvecHash, BLSScheme::Basic);

        std::vector<Signature> aggSigs;
        std::vector<PublicKey> aggPks;
        aggSigs.reserve(cvec.size());
        aggPks.reserve(cvec.size());

        for (const auto& qc : cvec) {
            if (qc.quorumPublicKey != first.quorumPublicKey || qc.quorumVvecHash != first.quorumVvecHash) {
                logger.Batch("quorumPublicKey or quorumVvecHash does not match, skipping");
                continue;
            }

            size_t signerIndex = membersMap[qc.proTxHash];
            const auto& m = members[signerIndex];

            fqc.signers[signerIndex] = true;
            aggSigs.emplace_back(qc.sig);
            aggPks.emplace_back(m->dmn->pdmnState->pubKeyOperator.Get());

            signerIds.emplace_back(m->id);
            thresholdSigs.emplace_back(qc.quorumSig);
        }

        cxxtimer::Timer t1(true);
        fqc.membersSig = Signature::AggregateSecure(aggSigs, aggPks, commitmentHash);
        t1.stop();

        cxxtimer::Timer t2(true);
        if (!fqc.quorumSig.Recover(thresholdSigs, signerIds)) {
            logger.Batch("failed to recover quorum sig");
            continue;
        }
        t2.stop();

        cxxtimer::Timer t3(true);
        if (!fqc.Verify({m_dmnman, m_qsnapman, m_chainman, m_quorum_base_block_index}, BLSScheme::Basic)) {
            logger.Batch("failed to verify final commitment");
            continue;
        }
        t3.stop();

        finalCommitments.emplace_back(fqc);

        logger.Batch("final commitment: validMembers=%d, signers=%d, quorumPublicKey=%s, time1=%d, time2=%d, time3=%d",
                        fqc.CountValidMembers(), fqc.CountSigners(), fqc.quorumPublicKey.ToString(),
                        t1.count(), t2.count(), t3.count());
    }

    logger.Flush();

    return finalCommitments;
}

template <typename Curve>
CFinalCommitment ActiveDKGSession<Curve>::FinalizeSingleCommitment()
{
    if (!AreWeMember()) {
        return {};
    }

    CDKGLogger logger(*this, __func__, __LINE__);

    CFinalCommitment fqc(params, m_quorum_base_block_index->GetBlockHash());

    fqc.signers[0] = true;
    fqc.validMembers[0] = true;

    // Without DKG the operator key doubles as the quorum key.
    fqc.quorumPublicKey = m_mn_activeman.GetPubKey();
    const bool isQuorumRotationEnabled{
        IsQuorumRotationEnabled(m_chainman.GetConsensus(), params, m_quorum_base_block_index)};
    fqc.nVersion = CFinalCommitment::GetVersion(isQuorumRotationEnabled,
                                                BLSSchemeAfter(m_quorum_base_block_index, m_chainman.GetConsensus()));
    fqc.quorumIndex = isQuorumRotationEnabled ? quorumIndex : 0;

    uint256 commitmentHash = BuildCommitmentHash(fqc.llmqType, fqc.quorumHash, fqc.validMembers, fqc.quorumPublicKey,
                                                 fqc.quorumVvecHash, BLSScheme::Basic);
    fqc.quorumSig = m_mn_activeman.Sign(commitmentHash);
    if (params.uses_plain_members_sig()) {
        fqc.membersSig = fqc.quorumSig;
    } else {
        std::array sigs{fqc.quorumSig};
        std::array keys{fqc.quorumPublicKey};
        fqc.membersSig = CBLSSignature::AggregateSecure(sigs, keys, commitmentHash);
    }

    if (!fqc.Verify({m_dmnman, m_qsnapman, m_chainman, m_quorum_base_block_index}, BLSScheme::Basic)) {
        logger.Batch("failed to verify final commitment");
        // The operator key may have changed since the work block.
        if (params.single_signer) return {};
        assert(false);
    }

    logger.Batch("final commitment: validMembers=%d, signers=%d, quorumPublicKey=%s", fqc.CountValidMembers(),
                 fqc.CountSigners(), fqc.quorumPublicKey.ToString());

    logger.Flush();

    return fqc;
}

template <typename Curve>
bool ActiveDKGSession<Curve>::MaybeDecrypt(const CBLSIESMultiRecipientObjects<SecretKey>& obj, size_t idx, SecretKey& ret_obj)
{
    return m_mn_activeman.Decrypt(obj, idx, ret_obj);
}

template class ActiveDKGSession<BLS12_381>;
} // namespace llmq
