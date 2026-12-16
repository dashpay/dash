// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_GOVERNANCE_SIGNING_H
#define BITCOIN_GOVERNANCE_SIGNING_H

#include <governance/object.h>
#include <governance/superblock.h>

#include <sync.h>
#include <uint256.h>

#include <memory>
#include <optional>
#include <vector>

class CActiveMasternodeManager;
class CBlockIndex;
class CDeterministicMNManager;
class CGovernanceManager;
class ChainstateManager;
class CMasternodeSync;

namespace governance {
class SuperblockManager;
}

class GovernanceSigner
{
private:
    CDeterministicMNManager& m_dmnman;
    CGovernanceManager& m_govman;
    governance::SuperblockManager& m_superblocks;
    const CActiveMasternodeManager& m_mn_activeman;
    const ChainstateManager& m_chainman;
    const CMasternodeSync& m_mn_sync;

private:
    struct FundingTriggerVote {
        uint256 hash;
        //! The payment list we support. CreateSuperblockCandidate returns nothing once we voted YES,
        //! so this is what other triggers are compared to.
        uint256 data_hash;
        int superblock_height{0};
    };
    mutable Mutex cs;
    std::optional<FundingTriggerVote> votedFundingYesTrigger GUARDED_BY(cs){std::nullopt};

public:
    GovernanceSigner() = delete;
    GovernanceSigner(const GovernanceSigner&) = delete;
    GovernanceSigner& operator=(const GovernanceSigner&) = delete;
    explicit GovernanceSigner(CDeterministicMNManager& dmnman, CGovernanceManager& govman,
                              governance::SuperblockManager& superblocks, const CActiveMasternodeManager& mn_activeman,
                              const ChainstateManager& chainman, const CMasternodeSync& mn_sync);

    void UpdatedBlockTip(const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(!cs);

private:
    bool HasAlreadyVotedFundingTrigger() const EXCLUSIVE_LOCKS_REQUIRED(cs);
    /** Whether the trigger this masternode voted for is still there, still counts for its
     *  superblock and still has the vote, signed by this masternode's keys. It does not after a
     *  change of the operator keys of the masternode that made it, or of this one: the
     *  masternode then votes anew, for a trigger that counts. */
    bool VotedFundingTriggerStands() const EXCLUSIVE_LOCKS_REQUIRED(cs);
    /** This masternode's funding vote on the object. Where lattice signatures are accepted, a
     *  vote that its keys at the tip did not sign is none, whether or not it has been cleaned
     *  up yet. */
    std::optional<vote_outcome_enum_t> GetFundingVote(const CGovernanceObject& govobj) const;
    bool VoteFundingTrigger(const uint256& nHash, const vote_outcome_enum_t outcome);
    std::optional<const CGovernanceObject> CreateGovernanceTrigger(const std::optional<const CSuperblock>& sb_opt);
    std::optional<const CSuperblock> CreateSuperblockCandidate(int nHeight) const EXCLUSIVE_LOCKS_REQUIRED(cs);
    void ResetVotedFundingTrigger() EXCLUSIVE_LOCKS_REQUIRED(cs);
    void VoteGovernanceTriggers(const std::optional<const CGovernanceObject>& trigger_opt,
                                std::optional<int> superblock_height, int nHeight) EXCLUSIVE_LOCKS_REQUIRED(cs);
};

#endif // BITCOIN_GOVERNANCE_SIGNING_H
