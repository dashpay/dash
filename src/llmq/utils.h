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

#include <chainparams.h>
#include <sync.h>
#include <uint256.h>

#include <gsl/pointers.h>

#include <functional>
#include <optional>
#include <unordered_set>
#include <vector>

class CBlock;
class CBlockIndex;
class CDeterministicMNManager;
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

/** How far pqai2 has come for the block after pindexPrev. */
struct Bls24State {
    //! The deployment is active: quorums on BLS24-509 run their DKGs and operators register keys
    bool enabled{false};
    //! It has been active for the switch delay: those quorums sign, and BLS12-381 is not relied on
    bool signing{false};
};
Bls24State GetBls24State(const ChainstateManager& chainman, const CBlockIndex* pindexPrev);
//! Whether the members that a mined commitment of a type leaves out of its valid members are PoSe-penalised, in a
//! block at this height. One curve penalises at a time. A commitment of BLS12-381 does until the quorums on
//! BLS24-509 sign, and not after: who can forge that curve can make a commitment name any member as failed. A
//! commitment of BLS24-509 does from that same block, the switch that the block's own chain decided, where the
//! type says so itself or the network does from a height (Consensus::Params::Bls24CommitmentPenalises), and
//! never before it: until the switch the DKGs of both curves run side by side, and a member that misses one round
//! would be penalised by each.
[[nodiscard]] inline bool CommitmentPenalisesMembers(const Consensus::Params& consensus,
                                                     const Consensus::LLMQParams& params, bool bls24_signing, int height,
                                                     int switch_height)
{
    return params.bls24 ? bls24_signing && consensus.Bls24CommitmentPenalises(params, height, switch_height)
                        : !bls24_signing;
}
//! The height from which the deployment is active, which it has to be for the block after pindexPrev
int GetBls24ActiveSince(const ChainstateManager& chainman, const CBlockIndex* pindexPrev);
//! Whether Platform's withdrawals can pass to a quorum on BLS24-509 with the block after
//! pindexPrev: their payload for it is one of the v24 deployment
bool CanSwitchPlatformToBls24(const ChainstateManager& chainman, const CBlockIndex* pindexPrev);
//! ChainstateManager::Bls24SwitchHeight and RecordBls24Decision, for code that does not see the class
int GetBls24SwitchHeight(const ChainstateManager& chainman, const CBlockIndex* known);
[[nodiscard]] bool RecordBls24Decision(const ChainstateManager& chainman, const CBlockIndex& index, int switch_height);

/** The quorum type whose ChainLock locks a block at the given height: the type that signs when
 *  that block is the tip, so the one on BLS24-509 from the block before the height from which
 *  those quorums sign. `known` is a block of the chain in question, at or past the height or not. */
Consensus::LLMQType GetChainLockQuorumType(const ChainstateManager& chainman, const CBlockIndex* known, int height);

//! Consensus::Params::InstantSendSigningType for the block after the tip, on the switch the tip's chain decided
Consensus::LLMQType GetInstantSendType(const ChainstateManager& chainman, const CBlockIndex* tip);
//! Consensus::Params::TakesInstantSendLock for a node at this tip
bool TakesInstantSendLock(const ChainstateManager& chainman, const CBlockIndex* tip, bool bls24_lock);

/** The quorum type that has a role in the block after pindexPrev. */
Consensus::LLMQType GetChainLocksType(const ChainstateManager& chainman, const CBlockIndex* pindexPrev);
Consensus::LLMQType GetPlatformType(const ChainstateManager& chainman, const CBlockIndex* pindexPrev);
Consensus::LLMQType GetMnhfType(const ChainstateManager& chainman, const CBlockIndex* pindexPrev);
std::vector<std::reference_wrapper<const Consensus::LLMQParams>> GetEnabledQuorumParams(
    const ChainstateManager& chainman, gsl::not_null<const CBlockIndex*> pindex);

namespace utils {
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

/** The members' signature of a final commitment: one signature of the commitment's hash for all its signers.
 *
 *  Of a quorum on BLS12-381 it is the aggregate with factors (CBLSSignature::AggregateSecure): an operator key
 *  of that curve is registered without a proof that its owner has the secret, and the factors keep a key that
 *  was chosen to cancel others from doing so.
 *
 *  Of a quorum on BLS24-509 it is the sum of the signers' signatures, verified against the sum of their
 *  operator keys with one check whatever their number (CBLSSignature::VerifyAggregatedOfPossessedKeys). That
 *  is sound because every operator key of the curve entered the masternode list with a proof of possession
 *  that names the masternode and the chain (role 4 of a key entry, in a ProUpPqTx or a ProRegTx). */
[[nodiscard]] CBLSSignature AggregateMembersSig(Span<CBLSSignature> sigs, Span<CBLSPublicKey> pks,
                                                const uint256& commitment_hash, BLSScheme scheme);
[[nodiscard]] bool VerifyMembersSig(const CBLSSignature& sig, Span<CBLSPublicKey> pks, const uint256& commitment_hash,
                                    BLSScheme scheme);

//! A signature of a final commitment for the queue of checks: the quorum's under one key, or the members' under
//! the keys of its signers (VerifyMembersSig)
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
