// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_ACTIVE_DKGSESSION_H
#define BITCOIN_ACTIVE_DKGSESSION_H

#include <llmq/blockprocessor.h>
#include <llmq/dkgsession.h>
#include <saltedhasher.h>
#include <sync.h>

#include <stddef.h>
#include <utility>
#include <vector>

class CBLSWorker;
class CBlockIndex;
class CDeterministicMNManager;
class ChainstateManager;
class uint256;
namespace Consensus {
struct LLMQParams;
} // namespace Consensus
namespace llmq {
class CDKGDebugManager;
} // namespace llmq
namespace llmq {
class CDKGSessionManager;
} // namespace llmq
namespace llmq {
class CQuorumSnapshotManager;
} // namespace llmq

class CActiveMasternodeManager;
class CDeterministicMNList;
class CSporkManager;
class CMasternodeMetaMan;

namespace llmq {
//! About a week of mainnet blocks
constexpr int SIGNING_HISTORY_WINDOW{4032};
//! About a day of mainnet blocks: how far ahead the at-risk check looks for records leaving the window
constexpr int SIGNING_HISTORY_EXPIRY_LOOKAHEAD{576};

std::pair<int, int> CountSignedCommitments(const SigningRecords& records, const CDeterministicMNList& mn_list,
                                           const uint256& proTxHash);
bool HasInsufficientSigningHistory(int valid, int signed_count);
//! Signing counts of the candidates to vote against for too little signing history, or none if
//! those votes would leave fewer than min_size of the candidates (the members not yet voted bad)
//! to form the quorum.
Uint256HashMap<std::pair<int, int>> SelectSigningHistoryVotes(const SigningRecords& records,
                                                              const CDeterministicMNList& mn_list,
                                                              const std::vector<uint256>& candidates, size_t min_size);

struct SigningHistorySummary {
    //! Only quorums based after this height count: the registration or last revival, -1 if not in the list
    int cutoff_height{-1};
    int valid{0};
    int signed_count{0};
    //! Valid commitments of quorums based after the most recent signed one
    int recent_unsigned{0};
    bool voted_bad{false};
    //! Whether one more unsigned commitment would get it voted bad, now or at some point while the records of
    //! quorums based until the expiring height leave the window. Several more within the time between two
    //! gatherings can still get it voted bad without a warning first.
    bool one_miss_from_voted_bad{false};
    //! Whether the history would get it voted bad at some point while the records of quorums based until
    //! the expiring height leave the window, even without another unsigned commitment
    bool voted_bad_after_expiry{false};
};
SigningHistorySummary SummarizeSigningHistory(const SigningRecords& records, const CDeterministicMNList& mn_list,
                                              const uint256& proTxHash, int expiring_until_height);
//! Heading towards being voted bad, but not there yet
bool IsSigningHistoryAtRisk(const SigningHistorySummary& summary);
//! The expiring height to summarize records gathered at gathering_height with
int SigningHistoryExpiringUntil(int gathering_height);

template <typename Curve>
class ActiveDKGSession final : public llmq::DKGSession<Curve>
{
    using Base = llmq::DKGSession<Curve>;
    using Base::blsWorker;
    using Base::cache;
    using Base::complaints;
    using Base::contributions;
    using Base::cs_pending;
    using Base::dkgDebugManager;
    using Base::dkgManager;
    using Base::invCs;
    using Base::justifications;
    using Base::m_chainman;
    using Base::m_dmnman;
    using Base::m_qsnapman;
    using Base::m_quorum_base_block_index;
    using Base::m_sk_contributions;
    using Base::MarkBadMember;
    using Base::memberIds;
    using Base::members;
    using Base::membersMap;
    using Base::myId;
    using Base::myIdx;
    using Base::myProTxHash;
    using Base::params;
    using Base::pendingContributionVerifications;
    using Base::prematureCommitments;
    using Base::quorumIndex;
    using Base::receivedSkContributions;
    using Base::receivedVvecs;
    using Base::ShouldSimulateError;
    using Base::validCommitments;
    using Base::vecEncryptedContributions;
    using Base::vvecContribution;
    using typename Base::Complaint;
    using typename Base::Contribution;
    using typename Base::Justification;
    using typename Base::PrematureCommitment;
    using typename Base::PublicKey;
    using typename Base::SecretKey;
    using typename Base::Signature;
    using typename Base::VerificationVectorPtr;

public:
    using Base::AreWeMember;
    using Base::GetMember;
    using Base::GetMyMemberIndex;

private:
    CMasternodeMetaMan& m_mn_metaman;
    const CQuorumBlockProcessor& m_qblockman;
    const CActiveMasternodeManager& m_mn_activeman;
    const CSporkManager& m_sporkman;

public:
    ActiveDKGSession() = delete;
    ActiveDKGSession(const ActiveDKGSession&) = delete;
    ActiveDKGSession& operator=(const ActiveDKGSession&) = delete;
    ActiveDKGSession(CBLSWorker& bls_worker, CDeterministicMNManager& dmnman, CDKGDebugManager& dkgdbgman,
                     CDKGSessionManager& qdkgsman, CMasternodeMetaMan& mn_metaman,
                     const CQuorumBlockProcessor& qblockman, CQuorumSnapshotManager& qsnapman,
                     const CActiveMasternodeManager& mn_activeman, const ChainstateManager& chainman,
                     const CSporkManager& sporkman, const CBlockIndex* base_block_index,
                     const Consensus::LLMQParams& llmq_params, const uint256& pro_tx_hash, int quorum_index);
    ~ActiveDKGSession() override;

public:
    // Phase 1: contribution
    std::optional<Contribution> Contribute() override;
    std::optional<Contribution> SendContributions() override;
    void VerifyPendingContributions() override EXCLUSIVE_LOCKS_REQUIRED(cs_pending);

    // Phase 2: complaint
    std::optional<Complaint> VerifyAndComplain(CConnman& connman) override EXCLUSIVE_LOCKS_REQUIRED(!cs_pending);
    void VerifyConnectionAndMinProtoVersions(CConnman& connman) const override;
    std::optional<Complaint> SendComplaint() override;

    // Phase 3: justification
    std::optional<Justification> VerifyAndJustify() override EXCLUSIVE_LOCKS_REQUIRED(!invCs);
    std::optional<Justification> SendJustification(const Uint256HashSet& forMembers) override;

    // Phase 4: commit
    std::optional<PrematureCommitment> VerifyAndCommit() override;
    std::optional<PrematureCommitment> SendCommitment() override;

    // Phase 5: aggregate/finalize
    std::vector<CFinalCommitment> FinalizeCommitments() EXCLUSIVE_LOCKS_REQUIRED(!invCs) override;

    // All Phases 5-in-1 for single-node-quorum
    CFinalCommitment FinalizeSingleCommitment() override;

private:
    //! CDKGSession
    bool MaybeDecrypt(const CBLSIESMultiRecipientObjects<SecretKey>& obj, size_t idx, SecretKey& ret_obj) override;
};
} // namespace llmq

#endif // BITCOIN_ACTIVE_DKGSESSION_H
