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
std::pair<int, int> CountSignedCommitments(const SigningRecords& records, const CDeterministicMNList& mn_list,
                                           const uint256& proTxHash);
bool HasInsufficientSigningHistory(int valid, int signed_count);
//! Signing counts of the candidates to vote against for too little signing history, or none if
//! those votes would leave fewer than min_size of the candidates (the members not yet voted bad)
//! to form the quorum.
Uint256HashMap<std::pair<int, int>> SelectSigningHistoryVotes(const SigningRecords& records,
                                                              const CDeterministicMNList& mn_list,
                                                              const std::vector<uint256>& candidates, size_t min_size);

class ActiveDKGSession final : public llmq::CDKGSession
{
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
                     const Consensus::LLMQParams& params, const uint256& pro_tx_hash, int quorum_index);
    ~ActiveDKGSession() override;

public:
    // Phase 1: contribution
    std::optional<CDKGContribution> Contribute() override;
    std::optional<CDKGContribution> SendContributions() override;
    void VerifyPendingContributions() override EXCLUSIVE_LOCKS_REQUIRED(cs_pending);

    // Phase 2: complaint
    std::optional<CDKGComplaint> VerifyAndComplain(CConnman& connman) override EXCLUSIVE_LOCKS_REQUIRED(!cs_pending);
    void VerifyConnectionAndMinProtoVersions(CConnman& connman) const override;
    std::optional<CDKGComplaint> SendComplaint() override;

    // Phase 3: justification
    std::optional<CDKGJustification> VerifyAndJustify() override EXCLUSIVE_LOCKS_REQUIRED(!invCs);
    std::optional<CDKGJustification> SendJustification(const Uint256HashSet& forMembers) override;

    // Phase 4: commit
    std::optional<CDKGPrematureCommitment> VerifyAndCommit() override;
    std::optional<CDKGPrematureCommitment> SendCommitment() override;

    // Phase 5: aggregate/finalize
    std::vector<CFinalCommitment> FinalizeCommitments() EXCLUSIVE_LOCKS_REQUIRED(!invCs) override;

    // All Phases 5-in-1 for single-node-quorum
    CFinalCommitment FinalizeSingleCommitment() override;

private:
    //! CDKGSession
    bool MaybeDecrypt(const CBLSIESMultiRecipientObjects<CBLSSecretKey>& obj, size_t idx, CBLSSecretKey& ret_obj) override;
};
} // namespace llmq

#endif // BITCOIN_ACTIVE_DKGSESSION_H
