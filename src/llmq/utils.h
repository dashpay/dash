// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_UTILS_H
#define BITCOIN_LLMQ_UTILS_H

#include <bls/bls.h>
#include <evo/snapshot_types.h>
#include <evo/types.h>
#include <llmq/params.h>
#include <saltedhasher.h>
#include <span.h>

#include <chainparams.h>
#include <sync.h>
#include <uint256.h>

#include <gsl/pointers.h>

#include <array>
#include <functional>
#include <optional>
#include <unordered_set>
#include <vector>

class CBlock;
class CBlockIndex;
class CDeterministicMNList;
class CDeterministicMNManager;
class CDeterministicMNState;
class ChainstateManager;
class CSporkManager;
namespace llmq {
class CQuorumSnapshotManager;
} // namespace llmq
namespace node {
class BlockManager;
} // namespace node

namespace llmq {
struct UtilParameters {
    CDeterministicMNManager& m_dmnman;
    CQuorumSnapshotManager& m_qsnapman;
    const ChainstateManager& m_chainman;
    gsl::not_null<const CBlockIndex*> m_base_index;

public:
    UtilParameters replace_index(gsl::not_null<const CBlockIndex*> base_index) const
    {
        return {m_dmnman, m_qsnapman, m_chainman, base_index};
    }
};

bool IsAllMembersConnectedEnabled(const Consensus::LLMQType llmqType, const CSporkManager& sporkman);
bool IsQuorumDKGEnabled(const CSporkManager& sporkman);
bool IsQuorumPoseEnabled(const Consensus::LLMQType llmqType, const CSporkManager& sporkman);
bool IsQuorumRotationEnabled(const Consensus::LLMQParams& llmqParams, gsl::not_null<const CBlockIndex*> pindex);

struct QuorumPosition {
    int16_t quorum_index;
    int base_height;
};
//! Whether enough newer quorums took this one's place, among those ScanQuorums returns for keepOldConnections, that
//! masternodes no longer keep its connections. With rotation only quorums of its own index count: an index whose
//! DKGs fail keeps signing with its last quorum.
bool IsQuorumReplaced(const Consensus::LLMQParams& llmq_params, const QuorumPosition& quorum,
                      const std::vector<QuorumPosition>& newest);

std::vector<Consensus::LLMQType> GetEnabledQuorumTypes(const ChainstateManager& chainman,
                                                       gsl::not_null<const CBlockIndex*> pindex);
std::vector<std::reference_wrapper<const Consensus::LLMQParams>> GetEnabledQuorumParams(
    const ChainstateManager& chainman, gsl::not_null<const CBlockIndex*> pindex);

namespace utils {
using QuorumMembers = std::vector<CDeterministicMNCPtr>;

//! The exact score modifier of a v20 work block is not known: nothing was
//! seeded for it and this node does not have the block.
class WorkBlockModifierUnavailableError : public BlockDataUnavailableError
{
public:
    using BlockDataUnavailableError::BlockDataUnavailableError;
};

/** The score modifier of a v20 work block: the one its coinbase ChainLock
 *  gives when this node has the block, otherwise the value a snapshot
 *  chainstate was seeded with. A snapshot chainstate with neither raises
 *  WorkBlockModifierUnavailableError. */
uint256 GetQuorumModifierForWorkBlock(const Consensus::LLMQParams& llmq_params, const node::BlockManager& blockman,
                                      gsl::not_null<const CBlockIndex*> work_index, const CQuorumSnapshotManager& qsnapman);
/** The score modifier `block`, a v20 work block whose index is `work_index`,
 *  gives from its coinbase ChainLock. */
uint256 GetWorkBlockModifier(const Consensus::LLMQParams& llmq_params, const CBlock& block, const CBlockIndex& work_index);

struct QuarterWalkResult {
    //! Candidate positions chosen for each quorum's new quarter
    std::vector<std::vector<size_t>> quarters;
    //! Skip list in the format stored in CQuorumSnapshot
    std::vector<int> skip_list;
};

//! Legacy builder loop over positions; returns quarters and the legacy skip list (incl. the
//! firstSkippedIndex == 0 quirk); nullopt where the legacy code returns empty quarters early.
std::optional<QuarterWalkResult> WalkLegacyQuarters(size_t list_size, size_t quorum_count, size_t quarter_size,
                                                    const std::vector<size_t>& used_counts,
                                                    const std::function<bool(size_t, size_t)>& can_add);
//! Legacy MODE_SKIPPING_ENTRIES / MODE_NO_SKIPPING rebuild loop over positions.
std::vector<std::vector<size_t>> ReplayLegacyQuarters(size_t list_size, size_t quorum_count, size_t quarter_size,
                                                       Span<const int> skip_list);

//! Step-encoded walk: skip_list holds the steps (visits across all quorum indices) at which a candidate was
//! skipped, the first absolute and each later one as a positive delta. can_add(quorum_index, position) returns
//! true if the candidate joins that index and must record the addition. nullopt if a delta doesn't fit in int.
std::optional<QuarterWalkResult> WalkNewQuarters(size_t list_size, size_t quorum_count, size_t quarter_size,
                                                 const std::function<bool(size_t, size_t)>& can_add);
//! Inverse of WalkNewQuarters; nullopt if skip_list is malformed, not fully consumed or would repeat a
//! position within a quarter.
std::optional<std::vector<std::vector<size_t>>> ReplayNewQuarters(size_t list_size, size_t quorum_count,
                                                                  size_t quarter_size, Span<const int> skip_list);
//! The skip list WalkLegacyQuarters stores for the same walk, given a WalkNewQuarters result whose quarters are
//! all full. ReplayLegacyQuarters doesn't always rebuild such a walk exactly once it wraps around the list, but
//! that is how legacy snapshots have always been rebuilt.
std::vector<int> LegacySkipListForWalk(size_t list_size, const QuarterWalkResult& walk);

//! Per quorum index, the four quarters in assembly order (H-3C, H-2C, H-C, new). Empty outer vector when
//! the cycle can't be computed (skip list overflow, or, when predicting, a previous cycle's snapshot is
//! malformed). Outside predictions a malformed snapshot is EvoDB corruption: the node is stopped and
//! EvoDbInconsistencyError thrown. GetAllQuorumMembers flattens this.
std::vector<std::array<QuorumMembers, 4>> ComputeRotationQuarters(const Consensus::LLMQParams& llmqParams,
                                                                  const UtilParameters& util_params,
                                                                  gsl::not_null<const CBlockIndex*> pWorkBlockIndex,
                                                                  int cycleBaseHeight, const uint256& modifier,
                                                                  bool predicting);
//! Whether the cycle starting at cycle_base was built with the legacy walk, before the step walk replaced it
bool IsLegacyRotationCycle(const Consensus::Params& params, const CBlockIndex& cycle_base);

struct BlsCheck {
    CBLSSignature m_sig;
    std::vector<CBLSPublicKey> m_pubkeys;
    uint256 m_msg_hash;
    std::string m_id_string;
    BLSScheme m_scheme{BLSScheme::Basic};

public:
    BlsCheck();
    BlsCheck(CBLSSignature sig, std::vector<CBLSPublicKey> pubkeys, uint256 msg_hash, std::string id_string,
             BLSScheme scheme);
    ~BlsCheck();

    bool operator()();
    void swap(BlsCheck& obj) noexcept;
};

uint256 DeterministicOutboundConnection(const uint256& proTxHash1, const uint256& proTxHash2);

std::unordered_set<size_t> CalcDeterministicWatchConnections(Consensus::LLMQType llmqType,
                                                             gsl::not_null<const CBlockIndex*> pQuorumBaseBlockIndex,
                                                             size_t memberCount, size_t connectionCount);

//! While one is alive on a thread, GetAllQuorumMembers() on that thread lets the EvoDbInconsistencyError from
//! ComputeRotationQuarters() through. Block validation holds one so that it reports the block as an error
//! instead of invalid; other callers just find no members while the node shuts down.
class EvoDbCorruptionThrowScope
{
public:
    EvoDbCorruptionThrowScope();
    ~EvoDbCorruptionThrowScope();
    EvoDbCorruptionThrowScope(const EvoDbCorruptionThrowScope&) = delete;
    EvoDbCorruptionThrowScope& operator=(const EvoDbCorruptionThrowScope&) = delete;

private:
    const bool m_prev;
};

//! The operator key a masternode has on a curve: its BLS12-381 key, or on BLS24-509 its key of role 4. Not valid
//! for a masternode without one.
CBLSPublicKey OperatorKeyOnCurve(const CDeterministicMNState& state, BLSCurve curve);

//! Whether at least four fifths of the selectable masternodes of the list that a quorum type draws from (its Evo
//! masternodes for a type that draws only those) have an operator key on BLS24-509: below the switch, a quorum type on
//! that curve takes no members otherwise (dips#201, "Members")
bool HasBls24KeyShare(const CDeterministicMNList& mn_list, bool evo_only);

// includes members which failed DKG
std::vector<CDeterministicMNCPtr> GetAllQuorumMembers(Consensus::LLMQType llmqType, const UtilParameters& util_params,
                                                      bool reset_cache = false);

// Predicts the members of a future v20 quorum from its already-known work block, before the
// quorum's own (cycle) base block exists on chain. Returns std::nullopt when V20 is not yet
// active at the work block (the pre-v20 modifier needs the future base block hash) or, for
// rotated types, when the historical snapshots needed for quarter rotation are not available.
std::optional<std::vector<CDeterministicMNCPtr>> ComputeQuorumMembersFromWorkBlock(
    Consensus::LLMQType llmqType, const UtilParameters& util_params, gsl::not_null<const CBlockIndex*> pWorkBlockIndex,
    int quorumHeight);

Uint256HashSet GetQuorumConnections(const Consensus::LLMQParams& llmqParams, const CSporkManager& sporkman,
                                    const UtilParameters& util_params, const uint256& forMember, bool onlyOutbound);

Uint256HashSet GetQuorumRelayMembers(const Consensus::LLMQParams& llmqParams, const UtilParameters& util_params,
                                     const uint256& forMember, bool onlyOutbound);
} // namespace utils
} // namespace llmq

#endif // BITCOIN_LLMQ_UTILS_H
