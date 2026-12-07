// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <llmq/utils.h>

#include <bls/bls.h>
#include <evo/deterministicmns.h>
#include <evo/evodb.h>
#include <llmq/cache.h>
#include <llmq/snapshot.h>
#include <llmq/types.h>
#include <masternode/meta.h>
#include <spork.h>
#include <util/helpers.h>
#include <util/std23.h>

#include <chainparams.h>
#include <deploymentstatus.h>
#include <node/blockstorage.h>
#include <random.h>
#include <util/time.h>
#include <validation.h>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <iterator>
#include <limits>
#include <map>
#include <optional>
#include <utility>

/**
 * Forward declarations
 */
std::optional<std::pair<CBLSSignature, uint32_t>> GetNonNullCoinbaseChainlock(const CBlock& block, int32_t height);

namespace {
using llmq::utils::QuorumMembers;

std::string ToString(const QuorumMembers& members)
{
    std::stringstream ss;
    for (const auto& mn : members) {
        ss << mn->proTxHash.ToString().substr(0, 16) << "|";
    }
    return ss.str();
}

struct MasternodeScore {
    arith_uint256 m_score;
    CDeterministicMNCPtr m_node;
};

struct QuorumQuarter : public llmq::CycleBase {
    std::vector<QuorumMembers> m_members;

public:
    explicit QuorumQuarter(size_t size) : m_members(size) {}
};

// QuorumMembers per quorumIndex at heights H-Cycle, H-2Cycles, H-3Cycles
struct PreviousQuorumQuarters {
    QuorumQuarter quarterHMinusC;
    QuorumQuarter quarterHMinus2C;
    QuorumQuarter quarterHMinus3C;

public:
    explicit PreviousQuorumQuarters(size_t s) : quarterHMinusC(s), quarterHMinus2C(s), quarterHMinus3C(s) {}

    std::vector<QuorumQuarter*> GetCycles() { return {&quarterHMinusC, &quarterHMinus2C, &quarterHMinus3C}; }
    std::vector<const QuorumQuarter*> GetCycles() const
    {
        return {&quarterHMinusC, &quarterHMinus2C, &quarterHMinus3C};
    }
};

arith_uint256 calculateQuorumScore(const CDeterministicMNCPtr& dmn, const uint256& modifier)
{
    // calculate sha256(sha256(proTxHash, confirmedHash), modifier) per MN
    // Please note that this is not a double-sha256 but a single-sha256
    // The first part is already precalculated (confirmedHashWithProRegTxHash)
    // TODO When https://github.com/bitcoin/bitcoin/pull/13191 gets backported, implement something that is similar but for single-sha256
    uint256 h;
    CSHA256 sha256;
    sha256.Write(dmn->pdmnState->confirmedHashWithProRegTxHash.begin(),
                 dmn->pdmnState->confirmedHashWithProRegTxHash.size());
    sha256.Write(modifier.begin(), modifier.size());
    sha256.Finalize(h.begin());
    return UintToArith256(h);
}

//! The ChainLock-derived modifier of a v20 work block from its own data.
uint256 ModifierFromBlock(const Consensus::LLMQParams& llmq_params, const CBlock& block, const CBlockIndex& work_index)
{
    if (const auto chainlock{GetNonNullCoinbaseChainlock(block, work_index.nHeight)}) {
        return ::SerializeHash(std::make_tuple(llmq_params.type, work_index.nHeight, chainlock->first));
    }
    return ::SerializeHash(std::make_pair(llmq_params.type, work_index.GetBlockHash()));
}

//! The modifier from the work block's own data, or nullopt when this node
//! does not have the block. One it has but cannot read raises
//! BlockDataReadError.
std::optional<uint256> ModifierFromWorkBlockData(const Consensus::LLMQParams& llmq_params,
                                                 const node::BlockManager& blockman,
                                                 gsl::not_null<const CBlockIndex*> work_index)
{
    const auto [have_data, block_pos]{WITH_LOCK(::cs_main, return std::make_pair(
        (work_index->nStatus & BLOCK_HAVE_DATA) != 0, work_index->GetBlockPos()))};
    if (!have_data) return std::nullopt;
    CBlock block;
    if (blockman.ReadBlockFromDisk(block, block_pos) != work_index->GetBlockHash()) {
        // A caller without cs_main can race pruning, which removes the block
        // after its status was read: then the node does not have it.
        if (WITH_LOCK(::cs_main, return (work_index->nStatus & BLOCK_HAVE_DATA) == 0)) return std::nullopt;
        throw BlockDataReadError(
            strprintf("quorum work block %s cannot be read", work_index->GetBlockHash().ToString()));
    }
    return ModifierFromBlock(llmq_params, block, *work_index);
}

uint256 GetHashModifier(const Consensus::LLMQParams& llmqParams, const Consensus::Params& consensus_params,
                        const node::BlockManager& blockman, gsl::not_null<const CBlockIndex*> pCycleQuorumBaseBlockIndex,
                        const llmq::CQuorumSnapshotManager& qsnapman)
{
    ASSERT_IF_DEBUG(pCycleQuorumBaseBlockIndex->nHeight % llmqParams.dkgInterval == 0);
    const CBlockIndex* pWorkBlockIndex = pCycleQuorumBaseBlockIndex->GetAncestor(pCycleQuorumBaseBlockIndex->nHeight - llmq::WORK_DIFF_DEPTH);

    if (DeploymentActiveAfter(pWorkBlockIndex, consensus_params, Consensus::DEPLOYMENT_V20)) {
        // v20 is active: calculate modifier using the new way.
        return llmq::utils::GetQuorumModifierForWorkBlock(llmqParams, blockman, Assert(pWorkBlockIndex), qsnapman);
    }

    // v20 isn't active yet: calculate modifier using the usual way
    if (llmqParams.useRotation) {
        return ::SerializeHash(std::make_pair(llmqParams.type, pWorkBlockIndex->GetBlockHash()));
    }
    return ::SerializeHash(std::make_pair(llmqParams.type, pCycleQuorumBaseBlockIndex->GetBlockHash()));
}

//! Whether a masternode has what a quorum type asks of its members beyond being valid and confirmed.
//! A quorum on BLS24-509 takes only masternodes that registered an operator key on that curve: its
//! DKG is signed by and encrypted to that key.
static bool IsEligibleMember(const CDeterministicMN& dmn, const bool onlyEvoNodes, const bool onlyBls24)
{
    if (onlyEvoNodes && dmn.nType != MnType::Evo) return false;
    return !onlyBls24 || dmn.pdmnState->HasBls24OperatorKey();
}

//! Whether a quorum on BLS24-509 based at base_height takes members from the masternode list of
//! its work block. Until the switch it does only if the share of the valid masternodes that the
//! switch asks for has registered a key: its members are drawn from those alone, and drawn from a
//! small registered minority a quorum would belong to whoever holds most of that minority. From
//! the switch on the registered masternodes are all there is to draw from.
static bool HasBls24Members(const ChainstateManager& chainman, const CBlockIndex* pWorkBlockIndex, int base_height,
                            const CDeterministicMNList& mn_list, const bool onlyEvoNodes)
{
    if (chainman.IsBls24SigningActiveAtHeight(pWorkBlockIndex, base_height)) return true;
    size_t valid{0};
    size_t registered{0};
    mn_list.ForEachMN(/*onlyValid=*/false, [&](const auto& dmn) {
        if (!dmn.pdmnState->IsQuorumSelectable()) return;
        if (onlyEvoNodes && dmn.nType != MnType::Evo) return;
        ++valid;
        if (dmn.pdmnState->HasBls24OperatorKey()) ++registered;
    });
    return chainman.GetConsensus().HasBls24KeyShare(registered, valid);
}

std::vector<MasternodeScore> CalculateScoresForQuorum(QuorumMembers&& dmns, const uint256& modifier, const bool onlyEvoNodes,
                                                      const bool onlyBls24)
{
    std::vector<MasternodeScore> scores;
    scores.reserve(dmns.size());

    for (auto& dmn : dmns) {
        if (!dmn->pdmnState->IsQuorumSelectable()) continue;
        if (dmn->pdmnState->confirmedHash.IsNull()) {
            // we only take confirmed MNs into account to avoid hash grinding on the ProRegTxHash to sneak MNs into a
            // future quorums
            continue;
        }
        if (!IsEligibleMember(*dmn, onlyEvoNodes, onlyBls24)) {
            continue;
        }
        scores.emplace_back(calculateQuorumScore(dmn, modifier), std::move(dmn));
    };
    return scores;
}

std::vector<MasternodeScore> CalculateScoresForQuorum(const CDeterministicMNList& mn_list, const uint256& modifier,
                                                      const bool onlyEvoNodes, const bool onlyBls24)
{
    std::vector<MasternodeScore> scores;
    scores.reserve(mn_list.GetCounts().total());

    mn_list.ForEachMNShared(/*onlyValid=*/false, [&](const auto& dmn) {
        if (!dmn->pdmnState->IsQuorumSelectable()) return;
        if (dmn->pdmnState->confirmedHash.IsNull()) {
            // we only take confirmed MNs into account to avoid hash grinding on the ProRegTxHash to sneak MNs into a
            // future quorums
            return;
        }
        if (!IsEligibleMember(*dmn, onlyEvoNodes, onlyBls24)) {
            return;
        }
        scores.emplace_back(calculateQuorumScore(dmn, modifier), dmn);
    });
    return scores;
}

/**
 * Calculate a quorum based on the modifier. The resulting list is deterministically sorted by score
 */
template <typename List>
QuorumMembers CalculateQuorum(List&& mn_list, const uint256& modifier, size_t maxSize = 0, const bool onlyEvoNodes = false,
                              const bool onlyBls24 = false)
{
    auto scores = CalculateScoresForQuorum(std::forward<List>(mn_list), modifier, onlyEvoNodes, onlyBls24);

    // sort is descending order
    std::sort(scores.rbegin(), scores.rend(), [](const MasternodeScore& a, const MasternodeScore& b) {
        if (a.m_score == b.m_score) {
            // this should actually never happen, but we should stay compatible with how the non-deterministic MNs did the sorting
            // TODO - add assert ?
            return a.m_node->collateralOutpoint < b.m_node->collateralOutpoint;
        }
        return a.m_score < b.m_score;
    });

    // return top maxSize entries only (if specified)
    if (maxSize > 0 && scores.size() > maxSize) {
        scores.resize(maxSize);
    }

    QuorumMembers result;
    result.reserve(scores.size());
    for (auto& [_, node] : scores) {
        result.emplace_back(std::move(node));
    }
    return result;
}

// nullopt if the snapshot's bitmap or skip list is malformed
std::optional<std::vector<QuorumMembers>> GetQuorumQuarterMembersBySnapshot(const Consensus::LLMQParams& llmqParams,
                                                                            CDeterministicMNManager& dmnman,
                                                                            const llmq::CQuorumSnapshotManager& qsnapman,
                                                                            const Consensus::Params& consensus_params,
                                                                            const node::BlockManager& blockman,
                                                                            const CBlockIndex* pCycleQuorumBaseBlockIndex,
                                                                            const llmq::CQuorumSnapshot& snapshot,
                                                                            int nHeight)
{
    if (!llmqParams.useRotation || pCycleQuorumBaseBlockIndex->nHeight % llmqParams.dkgInterval != 0) {
        ASSERT_IF_DEBUG(false);
        return std::vector<QuorumMembers>{};
    }

    std::vector<CDeterministicMNCPtr> sortedCombinedMns;
    {
        const CBlockIndex* pWorkBlockIndex = pCycleQuorumBaseBlockIndex->GetAncestor(
            pCycleQuorumBaseBlockIndex->nHeight - llmq::WORK_DIFF_DEPTH);
        auto mn_list = dmnman.GetListForBlock(pWorkBlockIndex);
        const auto modifier = GetHashModifier(llmqParams, consensus_params, blockman, pCycleQuorumBaseBlockIndex, qsnapman);
        auto sortedAllMns = CalculateQuorum(mn_list, modifier, /*maxSize=*/0, /*onlyEvoNodes=*/false, llmqParams.bls24);

        if (snapshot.activeQuorumMembers.size() < sortedAllMns.size()) {
            LogPrintf("%s -- snapshot bitmap too short, llmqType[%d] h[%d] from[%d]\n", __func__,
                      std23::to_underlying(llmqParams.type), pCycleQuorumBaseBlockIndex->nHeight, nHeight);
            return std::nullopt;
        }
        std::vector<CDeterministicMNCPtr> usedMNs;
        size_t i{0};
        for (const auto& dmn : sortedAllMns) {
            if (snapshot.activeQuorumMembers[i]) {
                usedMNs.push_back(dmn);
            } else {
                if (dmn->pdmnState->IsQuorumSelectable()) {
                    // the list begins with all the unused MNs
                    sortedCombinedMns.push_back(dmn);
                }
            }
            i++;
        }

        // Now add the already used MNs to the end of the list
        std::move(usedMNs.begin(), usedMNs.end(), std::back_inserter(sortedCombinedMns));
    }

    if (LogAcceptDebug(BCLog::LLMQ)) {
        LogPrint(BCLog::LLMQ, "%s h[%d] from[%d] sortedCombinedMns[%s]\n", __func__,
                 pCycleQuorumBaseBlockIndex->nHeight, nHeight, ToString(sortedCombinedMns));
    }

    size_t numQuorums = static_cast<size_t>(llmqParams.signingActiveQuorumCount);
    size_t quorumSize = static_cast<size_t>(llmqParams.size);
    auto quarterSize{quorumSize / 4};

    std::vector<QuorumMembers> quarterQuorumMembers(numQuorums);

    const bool legacy_mode{snapshot.mnSkipListMode == SnapshotSkipMode::MODE_NO_SKIPPING ||
                           snapshot.mnSkipListMode == SnapshotSkipMode::MODE_SKIPPING_ENTRIES};
    if (legacy_mode && sortedCombinedMns.empty()) {
        return quarterQuorumMembers;
    }

    const auto map_positions = [&](const std::vector<std::vector<size_t>>& positions) {
        for (const size_t i : util::irange(numQuorums)) {
            for (const size_t pos : positions[i]) {
                quarterQuorumMembers[i].push_back(sortedCombinedMns[pos]);
            }
        }
        return quarterQuorumMembers;
    };

    switch (snapshot.mnSkipListMode) {
    case SnapshotSkipMode::MODE_NO_SKIPPING:
        return map_positions(llmq::utils::ReplayLegacyQuarters(sortedCombinedMns.size(), numQuorums, quarterSize, {}));
    case SnapshotSkipMode::MODE_SKIPPING_ENTRIES: // List holds entries to be skipped
        return map_positions(llmq::utils::ReplayLegacyQuarters(sortedCombinedMns.size(), numQuorums, quarterSize,
                                                               snapshot.mnSkipList));
    case SnapshotSkipMode::MODE_SHORT_QUARTERS: {
        const auto positions = llmq::utils::ReplayNewQuarters(sortedCombinedMns.size(), numQuorums, quarterSize,
                                                              snapshot.mnSkipList);
        if (!positions) {
            LogPrintf("GetQuorumQuarterMembersBySnapshot -- malformed skip list in snapshot, llmqType[%d] h[%d] from[%d]\n",
                      std23::to_underlying(llmqParams.type), pCycleQuorumBaseBlockIndex->nHeight, nHeight);
            return std::nullopt;
        }
        return map_positions(*positions);
    }
    case SnapshotSkipMode::MODE_NO_SKIPPING_ENTRIES: // List holds entries to be kept
    case SnapshotSkipMode::MODE_ALL_SKIPPED:         // Every node was skipped. Returning empty quarterQuorumMembers
    default:
        return quarterQuorumMembers;
    }
}

QuorumMembers ComputeQuorumMembers(Consensus::LLMQType llmqType, const CChainParams& chainparams, const node::BlockManager& blockman,
                                   const CDeterministicMNList& mn_list, const CBlockIndex* pQuorumBaseBlockIndex,
                                   const llmq::CQuorumSnapshotManager& qsnapman)
{
    bool EvoOnly = chainparams.GetConsensus().IsPlatformType(llmqType) &&
                   DeploymentActiveAfter(pQuorumBaseBlockIndex, chainparams.GetConsensus(), Consensus::DEPLOYMENT_V19);
    const auto& llmq_params_opt = chainparams.GetLLMQ(llmqType);
    assert(llmq_params_opt.has_value());
    if (llmq_params_opt->useRotation || pQuorumBaseBlockIndex->nHeight % llmq_params_opt->dkgInterval != 0) {
        ASSERT_IF_DEBUG(false);
        return {};
    }

    const auto modifier = GetHashModifier(llmq_params_opt.value(), chainparams.GetConsensus(), blockman, pQuorumBaseBlockIndex,
                                          qsnapman);
    return CalculateQuorum(mn_list, modifier, llmq_params_opt->size, EvoOnly, llmq_params_opt->bls24);
}

void BuildQuorumSnapshot(const Consensus::LLMQParams& llmqParams, const CDeterministicMNList& allMns,
                         const CDeterministicMNList& mnUsedAtH, llmq::CQuorumSnapshot& quorumSnapshot,
                         std::vector<int>& skipList, const CBlockIndex* pCycleQuorumBaseBlockIndex, const uint256& modifier)
{
    if (!llmqParams.useRotation || pCycleQuorumBaseBlockIndex->nHeight % llmqParams.dkgInterval != 0) {
        ASSERT_IF_DEBUG(false);
        return;
    }

    const auto allMnsTotal = allMns.GetCounts().total();
    quorumSnapshot.activeQuorumMembers.resize(allMnsTotal);
    auto sortedAllMns = CalculateQuorum(allMns, modifier, /*maxSize=*/0, /*onlyEvoNodes=*/false, llmqParams.bls24);

    LogPrint(BCLog::LLMQ, "BuildQuorumSnapshot h[%d] numMns[%d]\n", pCycleQuorumBaseBlockIndex->nHeight,
             allMnsTotal);

    std::fill(quorumSnapshot.activeQuorumMembers.begin(), quorumSnapshot.activeQuorumMembers.end(), false);
    size_t index = {};
    for (const auto& dmn : sortedAllMns) {
        if (mnUsedAtH.HasMN(dmn->proTxHash)) {
            quorumSnapshot.activeQuorumMembers[index] = true;
        }
        index++;
    }

    if (skipList.empty()) {
        quorumSnapshot.mnSkipListMode = SnapshotSkipMode::MODE_NO_SKIPPING;
        quorumSnapshot.mnSkipList.clear();
    } else {
        quorumSnapshot.mnSkipListMode = SnapshotSkipMode::MODE_SKIPPING_ENTRIES;
        quorumSnapshot.mnSkipList = std::move(skipList);
    }
}

// nullopt only when the step walk's skip list overflows; no snapshot is stored then
std::optional<std::vector<QuorumMembers>> BuildNewQuorumQuarterMembers(const Consensus::LLMQParams& llmqParams,
                                                                       const llmq::UtilParameters& util_params,
                                                                       const CDeterministicMNList& allMns,
                                                                       const PreviousQuorumQuarters& previousQuarters,
                                                                       const uint256& modifier, int cycleBaseHeight,
                                                                       bool storeSnapshot, bool step_walk)
{
    if (!llmqParams.useRotation || cycleBaseHeight % llmqParams.dkgInterval != 0) {
        ASSERT_IF_DEBUG(false);
        return std::vector<QuorumMembers>{};
    }

    size_t nQuorums = static_cast<size_t>(llmqParams.signingActiveQuorumCount);
    std::vector<QuorumMembers> quarterQuorumMembers{nQuorums};

    size_t quorumSize = static_cast<size_t>(llmqParams.size);
    auto quarterSize{quorumSize / 4};

    if (!step_walk && allMns.GetCounts().selectable() < quarterSize) {
        return quarterQuorumMembers;
    }

    auto MnsUsedAtH = CDeterministicMNList();
    std::vector<CDeterministicMNList> MnsUsedAtHIndexed{nQuorums};

    // V19 is a buried deployment, so its state at the cycle base is a pure height check that
    // also works when the cycle base block is not mined yet
    bool skipRemovedMNs = cycleBaseHeight + 1 >=
                              util_params.m_chainman.GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_V19) ||
                          (util_params.m_chainman.GetParams().GetChainType() == ChainType::TESTNET);

    for (const size_t idx : util::irange(nQuorums)) {
        for (auto* prev_cycle : previousQuarters.GetCycles()) {
            for (const auto& mn : prev_cycle->m_members[idx]) {
                if (skipRemovedMNs && !allMns.HasMN(mn->proTxHash)) {
                    continue;
                }
                if (allMns.IsMNPoSeBanned(mn->proTxHash)) {
                    continue;
                }
                // (pqmn) A masternode that may no longer be selected counts as used no more than
                // a banned one does: it takes no new seat, and the quarter is filled without it
                if (const auto current{allMns.GetMN(mn->proTxHash)}; current && current->pdmnState->pq.quorumExcluded) {
                    continue;
                }
                try {
                    MnsUsedAtH.AddMN(mn);
                } catch (const std::runtime_error& e) {
                }
                try {
                    MnsUsedAtHIndexed[idx].AddMN(mn);
                } catch (const std::runtime_error& e) {
                }
            }
        }
    }

    std::vector<CDeterministicMNCPtr> MnsNotUsedAtH;
    allMns.ForEachMNShared(/*onlyValid=*/false, [&MnsUsedAtH, &MnsNotUsedAtH](const auto& dmn) {
        if (!MnsUsedAtH.HasMN(dmn->proTxHash)) {
            if (dmn->pdmnState->IsQuorumSelectable()) {
                MnsNotUsedAtH.push_back(dmn);
            }
        }
    });

    auto sortedMnsUsedAtHM = CalculateQuorum(MnsUsedAtH, modifier, /*maxSize=*/0, /*onlyEvoNodes=*/false, llmqParams.bls24);
    auto sortedCombinedMnsList = CalculateQuorum(std::move(MnsNotUsedAtH), modifier, /*maxSize=*/0,
                                                 /*onlyEvoNodes=*/false, llmqParams.bls24);
    for (auto& m : sortedMnsUsedAtHM) {
        sortedCombinedMnsList.push_back(std::move(m));
    }

    if (LogAcceptDebug(BCLog::LLMQ)) {
        LogPrint(BCLog::LLMQ, "%s h[%d] sortedCombinedMns[%s]\n", __func__, cycleBaseHeight,
                 ToString(sortedCombinedMnsList));
    }

    std::vector<size_t> usedCounts;
    usedCounts.reserve(nQuorums);
    for (const size_t i : util::irange(nQuorums)) {
        usedCounts.push_back(MnsUsedAtHIndexed[i].GetCounts().total());
    }

    const auto can_add = [&](size_t i, size_t pos) {
        if (MnsUsedAtHIndexed[i].HasMN(sortedCombinedMnsList[pos]->proTxHash)) return false;
        try {
            // NOTE: AddMN is the one that can throw exceptions, must be exicuted first
            MnsUsedAtHIndexed[i].AddMN(sortedCombinedMnsList[pos]);
            return true;
        } catch (const std::runtime_error& e) {
            return false;
        }
    };
    std::optional<llmq::utils::QuarterWalkResult> walk;
    bool short_quarters{false};
    if (step_walk) {
        // Before V19 outside testnet, a previous member removed from the list since stays a candidate, but a
        // snapshot only describes the work block's masternodes. A cycle a legacy snapshot can't represent (a
        // short quarter, or too few selectable masternodes) is therefore selected among those and stored in
        // MODE_SHORT_QUARTERS, even if this second walk fills every quarter.
        const auto removed = [&](const CDeterministicMNCPtr& dmn) { return !allMns.HasMN(dmn->proTxHash); };
        std::optional<std::vector<CDeterministicMNList>> used_before_walk;
        if (std::ranges::any_of(sortedCombinedMnsList, removed)) used_before_walk = MnsUsedAtHIndexed;
        walk = llmq::utils::WalkNewQuarters(sortedCombinedMnsList.size(), nQuorums, quarterSize, can_add);
        short_quarters = walk &&
                         std::ranges::any_of(walk->quarters, [&](const auto& q) { return q.size() < quarterSize; });
        const bool too_few_selectable{allMns.GetCounts().selectable() < quarterSize};
        if ((short_quarters || too_few_selectable) && used_before_walk) {
            std::erase_if(sortedCombinedMnsList, removed);
            MnsUsedAtHIndexed = std::move(*used_before_walk);
            walk = llmq::utils::WalkNewQuarters(sortedCombinedMnsList.size(), nQuorums, quarterSize, can_add);
            short_quarters = true;
        }
        if (!walk) {
            LogPrintf("%s -- skip list overflow, llmqType[%d] h[%d]\n", __func__, std23::to_underlying(llmqParams.type),
                      cycleBaseHeight);
            return std::nullopt;
        }
    } else {
        walk = llmq::utils::WalkLegacyQuarters(sortedCombinedMnsList.size(), nQuorums, quarterSize, usedCounts, can_add);
        if (!walk) {
            return std::vector<QuorumMembers>(nQuorums);
        }
    }
    for (const size_t i : util::irange(nQuorums)) {
        for (const size_t pos : walk->quarters[i]) {
            quarterQuorumMembers[i].push_back(sortedCombinedMnsList[pos]);
        }
    }

    if (storeSnapshot) {
        llmq::CQuorumSnapshot quorumSnapshot{};
        // With every quarter full, the step walk selected what the legacy walk would have, so store what it would
        // have stored and the cycle is rebuilt exactly as before
        if (step_walk && !short_quarters) {
            walk->skip_list = llmq::utils::LegacySkipListForWalk(sortedCombinedMnsList.size(), *walk);
        }
        // Index the bitset in member-selection order, including when the
        // modifier came from a seeded value.
        BuildQuorumSnapshot(llmqParams, allMns, MnsUsedAtH, quorumSnapshot, walk->skip_list, util_params.m_base_index, modifier);
        if (short_quarters) quorumSnapshot.mnSkipListMode = SnapshotSkipMode::MODE_SHORT_QUARTERS;
        util_params.m_qsnapman.StoreSnapshotForBlock(llmqParams.type, util_params.m_base_index, quorumSnapshot);
    }

    return quarterQuorumMembers;
}

// The quarter a past cycle added is rebuilt from that cycle's snapshot by each of the next three
// cycles; the result depends only on the cycle base block, so it is kept per block hash. A
// read_only lookup (prediction) uses the cache but never fills it, so a prediction never
// decides what validation later reads.
std::optional<std::vector<QuorumMembers>> GetQuorumQuarterMembersBySnapshotCached(
    const Consensus::LLMQParams& llmqParams, const llmq::UtilParameters& util_params,
    const CBlockIndex* pCycleQuorumBaseBlockIndex, const llmq::CQuorumSnapshot& snapshot, int nHeight, bool read_only)
{
    auto& cs_quarters{util_params.m_qsnapman.m_members_cache.cs_quarters};
    auto& mapQuarterMembers{util_params.m_qsnapman.m_members_cache.quarters_by_cycle};
    {
        LOCK(cs_quarters);
        if (!mapQuarterMembers.IsInitialized()) {
            mapQuarterMembers.Init(util_params.m_chainman.GetConsensus());
        }
        std::vector<QuorumMembers> members;
        if (mapQuarterMembers.get(llmqParams.type, pCycleQuorumBaseBlockIndex->GetBlockHash(), members)) {
            return members;
        }
    }
    auto members = GetQuorumQuarterMembersBySnapshot(llmqParams, util_params.m_dmnman, util_params.m_qsnapman,
                                                     util_params.m_chainman.GetConsensus(),
                                                     util_params.m_chainman.m_blockman, pCycleQuorumBaseBlockIndex,
                                                     snapshot, nHeight);
    if (members && !read_only) {
        LOCK(cs_quarters);
        mapQuarterMembers.insert(llmqParams.type, pCycleQuorumBaseBlockIndex->GetBlockHash(), *members);
    }
    return members;
}

std::vector<QuorumMembers> ComputeQuorumMembersByQuarterRotation(const Consensus::LLMQParams& llmqParams,
                                                                 const llmq::UtilParameters& util_params,
                                                                 gsl::not_null<const CBlockIndex*> pWorkBlockIndex,
                                                                 int cycleBaseHeight, const uint256& modifier,
                                                                 bool predicting)
{
    auto quarters = llmq::utils::ComputeRotationQuarters(llmqParams, util_params, pWorkBlockIndex, cycleBaseHeight,
                                                         modifier, predicting);
    std::vector<QuorumMembers> quorumMembers(quarters.size());
    for (const size_t i : util::irange(quarters.size())) {
        for (auto& quarter : quarters[i]) {
            std::move(quarter.begin(), quarter.end(), std::back_inserter(quorumMembers[i]));
        }
        if (LogAcceptDebug(BCLog::LLMQ)) {
            LogPrint(BCLog::LLMQ, "QuorumComposition h[%d] i[%d]: [%s]\n", cycleBaseHeight, i,
                     ToString(quorumMembers[i]));
        }
    }

    return quorumMembers;
}
} // anonymous namespace

namespace llmq {
static bool EvalSpork(const Consensus::LLMQType llmqType, const int64_t spork_value)
{
    if (spork_value == 0) {
        return true;
    }
    if (spork_value == 1 && !Consensus::IsMainnetSizedLLMQ(llmqType)) {
        return true;
    }
    return false;
}

bool IsAllMembersConnectedEnabled(const Consensus::LLMQType llmqType, const CSporkManager& sporkman)
{
    return EvalSpork(llmqType, sporkman.GetSporkValue(SPORK_21_QUORUM_ALL_CONNECTED));
}

bool IsQuorumDKGEnabled(const CSporkManager& sporkman) { return sporkman.IsSporkActive(SPORK_17_QUORUM_DKG_ENABLED); }

bool IsQuorumPoseEnabled(const Consensus::LLMQType llmqType, const CSporkManager& sporkman)
{
    return EvalSpork(llmqType, sporkman.GetSporkValue(SPORK_23_QUORUM_POSE));
}

bool IsQuorumRotationEnabled(const Consensus::LLMQParams& llmqParams, gsl::not_null<const CBlockIndex*> pindex)
{
    if (!llmqParams.useRotation) {
        return false;
    }

    int cycleQuorumBaseHeight = pindex->nHeight - (pindex->nHeight % llmqParams.dkgInterval);
    if (cycleQuorumBaseHeight < 1) {
        return false;
    }
    // It should activate at least 1 block prior to the cycle start
    return DeploymentActiveAfter(pindex->GetAncestor(cycleQuorumBaseHeight - 1), Params().GetConsensus(),
                                 Consensus::DEPLOYMENT_DIP0024);
}

bool IsQuorumReplaced(const Consensus::LLMQParams& llmq_params, const QuorumPosition& quorum,
                      const std::vector<QuorumPosition>& newest)
{
    const auto newer = std::ranges::count_if(newest, [&quorum](const QuorumPosition& other) {
        return other.quorum_index == quorum.quorum_index && other.base_height > quorum.base_height;
    });
    return newer >= llmq_params.max_cycles(llmq_params.keepOldConnections);
}

std::vector<Consensus::LLMQType> GetEnabledQuorumTypes(const ChainstateManager& chainman,
                                                       gsl::not_null<const CBlockIndex*> pindex)
{
    std::vector<Consensus::LLMQType> ret;
    ret.reserve(chainman.GetConsensus().llmqs.size());
    for (const auto& params : chainman.GetConsensus().llmqs) {
        if (chainman.IsQuorumTypeEnabled(params.type, pindex)) {
            ret.push_back(params.type);
        }
    }
    return ret;
}

Bls24State GetBls24State(const ChainstateManager& chainman, const CBlockIndex* pindexPrev)
{
    if (pindexPrev == nullptr || !DeploymentEnabled(chainman.GetConsensus(), Consensus::DEPLOYMENT_PQAI2) ||
        !DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_PQAI2)) {
        return {};
    }
    return {.enabled = true, .signing = chainman.IsBls24SigningActive(pindexPrev)};
}

int GetBls24ActiveSince(const ChainstateManager& chainman, const CBlockIndex* pindexPrev)
{
    return chainman.VersionBitsCacheFor(pindexPrev).StateSinceHeight(pindexPrev, chainman.GetConsensus(),
                                                                     Consensus::DEPLOYMENT_PQAI2);
}

bool CanSwitchPlatformToBls24(const ChainstateManager& chainman, const CBlockIndex* pindexPrev)
{
    return DeploymentActiveAfter(pindexPrev, chainman, Consensus::DEPLOYMENT_V24);
}

int GetBls24SwitchHeight(const ChainstateManager& chainman, const CBlockIndex* known)
{
    return chainman.Bls24SwitchHeight(known);
}

bool RecordBls24Decision(const ChainstateManager& chainman, const CBlockIndex& index, int switch_height)
{
    return chainman.RecordBls24Decision(index, switch_height);
}

Consensus::LLMQType GetChainLockQuorumType(const ChainstateManager& chainman, const CBlockIndex* known, int height)
{
    // A block is locked once it is the tip, by the type that signs then, which is the type in
    // force for the block after it. The types of BLS12-381 are retired by the same rule, so that
    // every block has one type that can lock it.
    return chainman.GetConsensus().ChainLocksType(chainman.IsBls24SigningActiveAtHeight(known, height + 1));
}

Consensus::LLMQType GetChainLocksType(const ChainstateManager& chainman, const CBlockIndex* pindexPrev)
{
    return chainman.GetConsensus().ChainLocksType(chainman.IsBls24SigningActive(pindexPrev));
}

Consensus::LLMQType GetInstantSendType(const ChainstateManager& chainman, const CBlockIndex* tip)
{
    return chainman.GetConsensus().InstantSendSigningType(chainman.InstantSendSwitchHeight(tip),
                                                          tip != nullptr ? tip->nHeight + 1 : 0);
}

bool TakesInstantSendLock(const ChainstateManager& chainman, const CBlockIndex* tip, bool bls24_lock)
{
    return Consensus::Params::TakesInstantSendLock(bls24_lock, chainman.InstantSendSwitchHeight(tip),
                                                   tip != nullptr ? tip->nHeight + 1 : 0);
}

Consensus::LLMQType GetPlatformType(const ChainstateManager& chainman, const CBlockIndex* pindexPrev)
{
    return chainman.GetConsensus().PlatformType(chainman.IsBls24SigningActive(pindexPrev));
}

Consensus::LLMQType GetMnhfType(const ChainstateManager& chainman, const CBlockIndex* pindexPrev)
{
    return chainman.GetConsensus().MnhfType(chainman.IsBls24SigningActive(pindexPrev));
}

std::vector<std::reference_wrapper<const Consensus::LLMQParams>> GetEnabledQuorumParams(
    const ChainstateManager& chainman, gsl::not_null<const CBlockIndex*> pindex)
{
    std::vector<std::reference_wrapper<const Consensus::LLMQParams>> ret;
    ret.reserve(chainman.GetConsensus().llmqs.size());

    std::copy_if(chainman.GetConsensus().llmqs.begin(), chainman.GetConsensus().llmqs.end(), std::back_inserter(ret),
                 [&pindex, &chainman](const auto& params) { return chainman.IsQuorumTypeEnabled(params.type, pindex); });

    return ret;
}

namespace utils {
uint256 GetQuorumModifierForWorkBlock(const Consensus::LLMQParams& llmq_params, const node::BlockManager& blockman,
                                      gsl::not_null<const CBlockIndex*> work_index, const CQuorumSnapshotManager& qsnapman)
{
    if (const auto from_block{ModifierFromWorkBlockData(llmq_params, blockman, work_index)}) return *from_block;
    // State derived from genesis keeps the legacy modifier of a block it does
    // not have; only a snapshot chainstate relies on seeded ones.
    if (!qsnapman.FromSnapshot()) return ::SerializeHash(std::make_pair(llmq_params.type, work_index->GetBlockHash()));
    if (const auto seeded{qsnapman.GetSeededQuorumModifier(llmq_params.type, work_index->GetBlockHash())}) return *seeded;
    throw WorkBlockModifierUnavailableError(
        strprintf("quorum score modifier of work block %s is not available", work_index->GetBlockHash().ToString()));
}

uint256 GetWorkBlockModifier(const Consensus::LLMQParams& llmq_params, const CBlock& block, const CBlockIndex& work_index)
{
    return ModifierFromBlock(llmq_params, block, work_index);
}

CBLSSignature AggregateMembersSig(Span<CBLSSignature> sigs, Span<CBLSPublicKey> pks, const uint256& commitment_hash,
                                  BLSScheme scheme)
{
    if (scheme == BLSScheme::Bls24) return CBLSSignature::AggregateInsecure(sigs);
    return CBLSSignature::AggregateSecure(sigs, pks, commitment_hash);
}

bool VerifyMembersSig(const CBLSSignature& sig, Span<CBLSPublicKey> pks, const uint256& commitment_hash, BLSScheme scheme)
{
    if (scheme == BLSScheme::Bls24) return sig.VerifyAggregatedOfPossessedKeys(pks, commitment_hash);
    return sig.VerifySecureAggregated(pks, commitment_hash, scheme);
}

std::optional<QuarterWalkResult> WalkLegacyQuarters(size_t list_size, size_t quorum_count, size_t quarter_size,
                                                    const std::vector<size_t>& used_counts,
                                                    const std::function<bool(size_t, size_t)>& can_add)
{
    QuarterWalkResult result;
    result.quarters.resize(quorum_count);
    size_t firstSkippedIndex = 0;
    size_t idx{0};
    for (const size_t i : util::irange(quorum_count)) {
        auto usedMNsCount = used_counts[i];
        bool updated{false};
        size_t initial_loop_idx = idx;
        while (result.quarters[i].size() < quarter_size && (usedMNsCount + result.quarters[i].size() < list_size)) {
            bool skip{true};
            if (can_add(i, idx)) {
                result.quarters[i].push_back(idx);
                updated = true;
                skip = false;
            }
            if (skip) {
                if (firstSkippedIndex == 0) {
                    firstSkippedIndex = idx;
                    result.skip_list.push_back(idx);
                } else {
                    result.skip_list.push_back(
                        static_cast<int>(static_cast<int64_t>(idx) - static_cast<int64_t>(firstSkippedIndex)));
                }
            }
            if (++idx == list_size) {
                idx = 0;
            }
            if (idx == initial_loop_idx) {
                // we made full "while" loop
                if (!updated) {
                    // there are not enough MNs, there is nothing we can do here
                    return std::nullopt;
                }
                // reset and try again
                updated = false;
            }
        }
    }
    return result;
}

std::vector<std::vector<size_t>> ReplayLegacyQuarters(size_t list_size, size_t quorum_count, size_t quarter_size,
                                                       Span<const int> skip_list)
{
    int64_t first_entry_index{0};
    std::vector<int> processesdSkipList;
    for (const auto& s : skip_list) {
        if (first_entry_index == 0) {
            first_entry_index = s;
            processesdSkipList.push_back(s);
        } else {
            processesdSkipList.push_back(static_cast<int>(first_entry_index + s));
        }
    }

    std::vector<std::vector<size_t>> quarters(quorum_count);
    int idx = 0;
    auto itsk = processesdSkipList.begin();
    for (const size_t i : util::irange(quorum_count)) {
        while (quarters[i].size() < quarter_size) {
            if (itsk != processesdSkipList.end() && idx == *itsk) {
                itsk++;
            } else {
                quarters[i].push_back(idx);
            }
            idx++;
            if (idx == static_cast<int>(list_size)) {
                idx = 0;
            }
        }
    }
    return quarters;
}

std::optional<QuarterWalkResult> WalkNewQuarters(size_t list_size, size_t quorum_count, size_t quarter_size,
                                                 const std::function<bool(size_t, size_t)>& can_add)
{
    QuarterWalkResult result;
    result.quarters.resize(quorum_count);
    size_t step{0};
    size_t prev_skip_step{0};
    for (const size_t i : util::irange(quorum_count)) {
        size_t consecutive_skips{0};
        while (list_size > 0 && result.quarters[i].size() < quarter_size && consecutive_skips < list_size) {
            const size_t pos = step % list_size;
            if (can_add(i, pos)) {
                result.quarters[i].push_back(pos);
                consecutive_skips = 0;
            } else {
                const size_t delta = step - prev_skip_step;
                if (delta > static_cast<size_t>(std::numeric_limits<int>::max())) return std::nullopt;
                result.skip_list.push_back(static_cast<int>(delta));
                prev_skip_step = step;
                ++consecutive_skips;
            }
            ++step;
        }
    }
    return result;
}

std::optional<std::vector<std::vector<size_t>>> ReplayNewQuarters(size_t list_size, size_t quorum_count,
                                                                  size_t quarter_size, Span<const int> skip_list)
{
    std::vector<size_t> skip_steps;
    skip_steps.reserve(skip_list.size());
    for (const int entry : skip_list) {
        if (skip_steps.empty() ? entry < 0 : entry <= 0) return std::nullopt;
        const size_t delta = static_cast<size_t>(entry);
        if (!skip_steps.empty() && delta > std::numeric_limits<size_t>::max() - skip_steps.back()) return std::nullopt;
        skip_steps.push_back(skip_steps.empty() ? delta : skip_steps.back() + delta);
    }

    std::vector<std::vector<size_t>> quarters(quorum_count);
    size_t step{0};
    size_t next_skip{0};
    for (const size_t i : util::irange(quorum_count)) {
        size_t consecutive_skips{0};
        std::vector<bool> in_quarter(list_size, false);
        while (list_size > 0 && quarters[i].size() < quarter_size && consecutive_skips < list_size) {
            if (next_skip < skip_steps.size() && skip_steps[next_skip] == step) {
                ++next_skip;
                ++consecutive_skips;
            } else {
                const size_t pos = step % list_size;
                if (in_quarter[pos]) return std::nullopt;
                in_quarter[pos] = true;
                quarters[i].push_back(pos);
                consecutive_skips = 0;
            }
            ++step;
        }
    }
    if (next_skip != skip_steps.size()) return std::nullopt;
    return quarters;
}

std::vector<int> LegacySkipListForWalk(size_t list_size, const QuarterWalkResult& walk)
{
    // Same encoding as WalkLegacyQuarters: the first skipped position, then positions relative to it
    std::vector<int> legacy;
    legacy.reserve(walk.skip_list.size());
    size_t first_skipped{0};
    size_t step{0};
    for (size_t k{0}; k < walk.skip_list.size(); ++k) {
        step = k == 0 ? static_cast<size_t>(walk.skip_list[k]) : step + static_cast<size_t>(walk.skip_list[k]);
        const size_t pos{step % list_size};
        if (first_skipped == 0) {
            first_skipped = pos;
            legacy.push_back(static_cast<int>(pos));
        } else {
            legacy.push_back(static_cast<int>(static_cast<int64_t>(pos) - static_cast<int64_t>(first_skipped)));
        }
    }
    return legacy;
}

BlsCheck::BlsCheck() = default;

BlsCheck::BlsCheck(CBLSSignature sig, std::vector<CBLSPublicKey> pubkeys, uint256 msg_hash, std::string id_string,
                   BLSScheme scheme) :
    m_sig(sig),
    m_pubkeys(std::move(pubkeys)),
    m_msg_hash(msg_hash),
    m_id_string(std::move(id_string)),
    m_scheme(scheme)
{
}

BlsCheck::~BlsCheck() = default;

bool BlsCheck::operator()()
{
    if (m_pubkeys.size() > 1) {
        if (!VerifyMembersSig(m_sig, m_pubkeys, m_msg_hash, m_scheme)) {
            LogPrint(BCLog::LLMQ, "%s\n", m_id_string);
            return false;
        }
    } else if (m_pubkeys.size() == 1) {
        if (!m_sig.VerifyInsecure(m_pubkeys.back(), m_msg_hash, m_scheme)) {
            LogPrint(BCLog::LLMQ, "%s\n", m_id_string);
            return false;
        }
    } else {
        // we should not get there ever
        LogPrint(BCLog::LLMQ, "%s - no public keys are provided\n", m_id_string);
        return false;
    }
    return true;
}

void BlsCheck::swap(BlsCheck& obj) noexcept
{
    std::swap(m_sig, obj.m_sig);
    std::swap(m_pubkeys, obj.m_pubkeys);
    std::swap(m_msg_hash, obj.m_msg_hash);
    std::swap(m_id_string, obj.m_id_string);
    std::swap(m_scheme, obj.m_scheme);
}

// Computes the quarters of all quorum indexes of the cycle starting at cycleBaseHeight, which
// is not required to be mined yet: everything is derived from the cycle's work block. No
// snapshot is stored when predicting a future cycle.
std::vector<std::array<QuorumMembers, 4>> ComputeRotationQuarters(const Consensus::LLMQParams& llmqParams,
                                                                  const UtilParameters& util_params,
                                                                  gsl::not_null<const CBlockIndex*> pWorkBlockIndex,
                                                                  int cycleBaseHeight, const uint256& modifier,
                                                                  bool predicting)
{
    const int cycleLength = llmqParams.dkgInterval;
    if (!llmqParams.useRotation || cycleBaseHeight % llmqParams.dkgInterval != 0) {
        ASSERT_IF_DEBUG(false);
        return {};
    }
    const auto nQuorums{static_cast<size_t>(llmqParams.signingActiveQuorumCount)};
    const ChainstateManager& chainman{util_params.m_chainman};
    // A predicted cycle's base may not be mined yet, and then it can't be one of the historical legacy cycles
    const CBlockIndex* cycle_base{predicting ? util_params.m_base_index->GetAncestor(cycleBaseHeight)
                                             : util_params.m_base_index.get()};
    const bool step_walk{cycle_base == nullptr || !IsLegacyRotationCycle(chainman.GetConsensus(), *cycle_base)};

    CDeterministicMNList allMns = util_params.m_dmnman.GetListForBlock(pWorkBlockIndex);
    LogPrint(BCLog::LLMQ, "ComputeQuorumMembersByQuarterRotation llmqType[%d] nHeight[%d] allMns[%d]\n",
             std23::to_underlying(llmqParams.type), cycleBaseHeight, allMns.GetCounts().enabled());
    if (llmqParams.bls24 && !HasBls24Members(chainman, pWorkBlockIndex, cycleBaseHeight, allMns, /*onlyEvoNodes=*/false)) {
        // As a cycle with too few masternodes: no members and no snapshot for later cycles to build on
        return std::vector<std::array<QuorumMembers, 4>>(nQuorums);
    }

    PreviousQuorumQuarters previousQuarters(nQuorums);
    auto prev_cycles{previousQuarters.GetCycles()};
    for (size_t idx{0}; idx < prev_cycles.size(); idx++) {
        prev_cycles[idx]->m_cycle_index = pWorkBlockIndex->GetAncestor(cycleBaseHeight - (cycleLength * (idx + 1)));
        if (prev_cycles[idx]->m_cycle_index == nullptr) {
            if (predicting) return {};
            break;
        }
        if (auto opt_snap = util_params.m_qsnapman.GetSnapshotForBlock(llmqParams.type, prev_cycles[idx]->m_cycle_index);
            opt_snap.has_value()) {
            prev_cycles[idx]->m_snap = opt_snap.value();
        } else {
            // Below a snapshot base only carried quarters exist. Computing or
            // predicting from fewer quarters, or reporting them as not yet
            // available, would misstate the result, so report a missing
            // applicable quarter as unavailable instead. A cycle that never
            // had one (before rotation or the type) keeps the legacy break.
            const CBlockIndex* missing{prev_cycles[idx]->m_cycle_index};
            if (util_params.m_qsnapman.IsCarriedOnly(missing) && llmq::IsQuorumRotationEnabled(llmqParams, missing) &&
                chainman.IsQuorumTypeEnabled(llmqParams.type, missing->pprev)) {
                throw BlockDataUnavailableError(strprintf("Quorum snapshot for block %s %s",
                                                          missing->GetBlockHash().ToString(),
                                                          BLOCK_DATA_UNAVAILABLE_SUFFIX));
            }
            if (predicting) return {};
            // TODO: Check if it is triggered from outside (P2P, block validation) and maybe throw an exception
            // assert(false);
            break;
        }
        auto members = GetQuorumQuarterMembersBySnapshotCached(llmqParams, util_params, prev_cycles[idx]->m_cycle_index,
                                                               prev_cycles[idx]->m_snap, cycleBaseHeight,
                                                               /*read_only=*/predicting);
        if (!members) {
            if (predicting) return {};
            // Only a corrupted snapshot fails to replay. Stop before anything built on it is
            // stored or cached; the block being validated isn't at fault.
            const std::string msg{strprintf("%s -- EvoDB quorum snapshot for llmqType[%d] at block %s can't be "
                                            "replayed, please restart with -reindex-chainstate",
                                            __func__, std23::to_underlying(llmqParams.type),
                                            prev_cycles[idx]->m_cycle_index->GetBlockHash().ToString())};
            chainman.GetNotifications().fatalError(msg);
            throw EvoDbInconsistencyError(msg);
        }
        prev_cycles[idx]->m_members = std::move(*members);
    }

    auto newQuarterMembers = BuildNewQuorumQuarterMembers(llmqParams, util_params, allMns, previousQuarters, modifier,
                                                          cycleBaseHeight, /*storeSnapshot=*/!predicting, step_walk);
    if (!newQuarterMembers) {
        return {};
    }
    // TODO: Check if it is triggered from outside (P2P, block validation) and maybe throw an exception
    // assert (!newQuarterMembers->empty());

    if (LogAcceptDebug(BCLog::LLMQ)) {
        for (const size_t i : util::irange(nQuorums)) {
            std::stringstream ss;
            for (size_t idx = prev_cycles.size(); idx > 0; --idx) {
                const size_t cycle = idx - 1;
                ss << strprintf(" %dCmns[%s]", cycle, ToString(prev_cycles[cycle]->m_members[i]));
            }
            ss << strprintf(" new[%s]", ToString((*newQuarterMembers)[i]));
            LogPrint(BCLog::LLMQ, "QuarterComposition h[%d] i[%d]:%s\n", cycleBaseHeight, i, ss.str());
        }
    }

    std::vector<std::array<QuorumMembers, 4>> quarters(nQuorums);
    for (const size_t i : util::irange(nQuorums)) {
        quarters[i] = {std::move(previousQuarters.quarterHMinus3C.m_members[i]),
                       std::move(previousQuarters.quarterHMinus2C.m_members[i]),
                       std::move(previousQuarters.quarterHMinusC.m_members[i]), std::move((*newQuarterMembers)[i])};
    }
    return quarters;
}

bool IsLegacyRotationCycle(const Consensus::Params& params, const CBlockIndex& cycle_base)
{
    return std::ranges::find(params.llmqLegacyRotationCycles, cycle_base.GetBlockHash()) !=
           params.llmqLegacyRotationCycles.end();
}

std::optional<std::vector<CDeterministicMNCPtr>> ComputeQuorumMembersFromWorkBlock(
    Consensus::LLMQType llmqType, const UtilParameters& util_params, gsl::not_null<const CBlockIndex*> pWorkBlockIndex,
    int quorumHeight)
{
    const Consensus::Params& consensus{util_params.m_chainman.GetConsensus()};
    const auto& llmq_params_opt = util_params.m_chainman.GetParams().GetLLMQ(llmqType);
    if (!llmq_params_opt.has_value()) {
        ASSERT_IF_DEBUG(false);
        return std::nullopt;
    }
    const auto& llmq_params = llmq_params_opt.value();

    const int quorumIndex{quorumHeight % llmq_params.dkgInterval};
    const int cycleBaseHeight{quorumHeight - quorumIndex};
    if (quorumIndex < 0 || quorumIndex >= (llmq_params.useRotation ? llmq_params.signingActiveQuorumCount : 1) ||
        pWorkBlockIndex->nHeight != cycleBaseHeight - llmq::WORK_DIFF_DEPTH) {
        ASSERT_IF_DEBUG(false);
        return std::nullopt;
    }

    if (!DeploymentActiveAfter(pWorkBlockIndex.get(), consensus, Consensus::DEPLOYMENT_V20)) {
        // pre-v20 modifier calculation needs the future (cycle) quorum base block context, which isn't known yet.
        return std::nullopt;
    }

    const auto modifier = GetQuorumModifierForWorkBlock(llmq_params, util_params.m_chainman.m_blockman, pWorkBlockIndex,
                                                        util_params.m_qsnapman);

    if (!llmq_params.useRotation) {
        // Canonical member selection gates EvoOnly on V19 at the future quorum base block; V19
        // is a buried deployment, so that state is a pure height check even though the block
        // itself is not mined yet.
        const bool EvoOnly = consensus.IsPlatformType(llmq_params.type) &&
                             quorumHeight + 1 >= consensus.DeploymentHeight(Consensus::DEPLOYMENT_V19);
        const auto mn_list{util_params.m_dmnman.GetListForBlock(pWorkBlockIndex)};
        if (llmq_params.bls24 && !HasBls24Members(util_params.m_chainman, pWorkBlockIndex, quorumHeight, mn_list, EvoOnly)) {
            return QuorumMembers{};
        }
        return CalculateQuorum(mn_list, modifier, llmq_params.size, EvoOnly, llmq_params.bls24);
    }

    auto quorumMembers = ComputeQuorumMembersByQuarterRotation(llmq_params, util_params, pWorkBlockIndex,
                                                               cycleBaseHeight, modifier, /*predicting=*/true);
    if (quorumMembers.empty()) {
        return std::nullopt;
    }
    return quorumMembers[quorumIndex];
}

namespace {
thread_local bool g_throw_on_evodb_corruption{false};
} // namespace

EvoDbCorruptionThrowScope::EvoDbCorruptionThrowScope() :
    m_prev{std::exchange(g_throw_on_evodb_corruption, true)}
{
}

EvoDbCorruptionThrowScope::~EvoDbCorruptionThrowScope() { g_throw_on_evodb_corruption = m_prev; }

QuorumMembers GetAllQuorumMembers(Consensus::LLMQType llmqType, const UtilParameters& util_params, bool reset_cache)
{
    auto& members_cache{util_params.m_qsnapman.m_members_cache};
    auto& cs_members{members_cache.cs_members};
    auto& mapQuorumMembers{members_cache.by_quorum};
    auto& cs_indexed_members{members_cache.cs_indexed};
    auto& mapIndexedQuorumMembers{members_cache.by_cycle_index};
    auto& cs_quarters{members_cache.cs_quarters};
    auto& mapQuarterMembers{members_cache.quarters_by_cycle};

    // A parentless base index (genesis) can never host a quorum. IsQuorumTypeEnabled() handles the
    // null, but say so explicitly here: this is reached with an attacker-supplied quorumHash via
    // CFinalCommitment::Verify(), so it must reject rather than trip a precondition.
    if (util_params.m_base_index->pprev == nullptr ||
        !util_params.m_chainman.IsQuorumTypeEnabled(llmqType, util_params.m_base_index->pprev)) {
        return {};
    }

    std::vector<CDeterministicMNCPtr> quorumMembers;
    {
        LOCK(cs_members);
        if (!mapQuorumMembers.IsInitialized()) {
            mapQuorumMembers.Init(util_params.m_chainman.GetConsensus());
        }
        if (reset_cache) {
            mapQuorumMembers.clear(llmqType);
        } else if (mapQuorumMembers.get(llmqType, util_params.m_base_index->GetBlockHash(), quorumMembers)) {
            return quorumMembers;
        }
    }

    const auto& llmq_params_opt = util_params.m_chainman.GetParams().GetLLMQ(llmqType);
    assert(llmq_params_opt.has_value());
    const auto& llmq_params = llmq_params_opt.value();

    if (IsQuorumRotationEnabled(llmq_params, util_params.m_base_index)) {
        if (LOCK(cs_indexed_members); !mapIndexedQuorumMembers.IsInitialized()) {
            mapIndexedQuorumMembers.Init(util_params.m_chainman.GetConsensus());
        }
        /*
         * Quorums created with rotation are now created in a different way. All signingActiveQuorumCount are created
         * during the period of dkgInterval. But they are not created exactly in the same block, they are spread
         * overtime: one quorum in each block until all signingActiveQuorumCount are created. The new concept of
         * quorumIndex is introduced in order to identify them. In every dkgInterval blocks (also called
         * CycleQuorumBaseBlock), the spread quorum creation starts like this: For quorumIndex = 0 :
         * signingActiveQuorumCount Quorum Q with quorumIndex is created at height CycleQuorumBaseBlock + quorumIndex
         */

        int quorumIndex = util_params.m_base_index->nHeight % llmq_params.dkgInterval;
        if (quorumIndex >= llmq_params.signingActiveQuorumCount) {
            return {};
        }
        int cycleQuorumBaseHeight = util_params.m_base_index->nHeight - quorumIndex;
        const CBlockIndex* pCycleQuorumBaseBlockIndex = util_params.m_base_index->GetAncestor(cycleQuorumBaseHeight);

        /*
         * Since mapQuorumMembers stores Quorum members per block hash, and we don't know yet the block hashes of blocks
         * for all quorumIndexes (since these blocks are not created yet) We store them in a second cache
         * mapIndexedQuorumMembers which stores them by {CycleQuorumBaseBlockHash, quorumIndex}
         */
        if (reset_cache) {
            LOCK2(cs_indexed_members, cs_quarters);
            mapIndexedQuorumMembers.clear(llmqType);
            mapQuarterMembers.clear(llmqType);
        } else if (LOCK(cs_indexed_members); mapIndexedQuorumMembers.get(
                       llmqType, std::pair(pCycleQuorumBaseBlockIndex->GetBlockHash(), quorumIndex), quorumMembers)) {
            LOCK(cs_members);
            mapQuorumMembers.insert(llmqType, util_params.m_base_index->GetBlockHash(), quorumMembers);
            return quorumMembers;
        }

        const CBlockIndex* pWorkBlockIndex = pCycleQuorumBaseBlockIndex->GetAncestor(cycleQuorumBaseHeight -
                                                                                     WORK_DIFF_DEPTH);
        const auto modifier = GetHashModifier(llmq_params, util_params.m_chainman.GetConsensus(),
                                              util_params.m_chainman.m_blockman, pCycleQuorumBaseBlockIndex,
                                              util_params.m_qsnapman);
        std::vector<QuorumMembers> q;
        try {
            q = ComputeQuorumMembersByQuarterRotation(llmq_params, util_params.replace_index(pCycleQuorumBaseBlockIndex),
                                                      pWorkBlockIndex, cycleQuorumBaseHeight, modifier,
                                                      /*predicting=*/false);
        } catch (const EvoDbInconsistencyError&) {
            if (g_throw_on_evodb_corruption) throw;
            return {};
        }
        if (q.empty()) {
            return {};
        }
        quorumMembers = q[quorumIndex];

        LOCK(cs_indexed_members);
        for (const size_t i : util::irange(q.size())) {
            mapIndexedQuorumMembers.emplace(llmqType, std::make_pair(pCycleQuorumBaseBlockIndex->GetBlockHash(), i),
                                            std::move(q[i]));
        }
    } else {
        const CBlockIndex* pWorkBlockIndex = DeploymentActiveAfter(util_params.m_base_index,
                                                                   util_params.m_chainman.GetConsensus(),
                                                                   Consensus::DEPLOYMENT_V20)
                                                 ? util_params.m_base_index->GetAncestor(
                                                       util_params.m_base_index->nHeight - WORK_DIFF_DEPTH)
                                                 : util_params.m_base_index.get();
        CDeterministicMNList mn_list = util_params.m_dmnman.GetListForBlock(pWorkBlockIndex);
        const bool EvoOnly{util_params.m_chainman.GetConsensus().IsPlatformType(llmqType) &&
                           DeploymentActiveAfter(util_params.m_base_index, util_params.m_chainman.GetConsensus(),
                                                 Consensus::DEPLOYMENT_V19)};
        if (!llmq_params.bls24 ||
            HasBls24Members(util_params.m_chainman, pWorkBlockIndex, util_params.m_base_index->nHeight, mn_list, EvoOnly)) {
            quorumMembers = ComputeQuorumMembers(llmqType, util_params.m_chainman.GetParams(),
                                                 util_params.m_chainman.m_blockman, mn_list, util_params.m_base_index,
                                                 util_params.m_qsnapman);
        }
    }

    LOCK(cs_members);
    mapQuorumMembers.insert(llmqType, util_params.m_base_index->GetBlockHash(), quorumMembers);
    return quorumMembers;
}

uint256 DeterministicOutboundConnection(const uint256& proTxHash1, const uint256& proTxHash2)
{
    // We need to deterministically select who is going to initiate the connection. The naive way would be to simply
    // return the min(proTxHash1, proTxHash2), but this would create a bias towards MNs with a numerically low
    // hash. To fix this, we return the proTxHash that has the lowest value of:
    //   hash(min(proTxHash1, proTxHash2), max(proTxHash1, proTxHash2), proTxHashX)
    // where proTxHashX is the proTxHash to compare
    uint256 h1;
    uint256 h2;
    if (proTxHash1 < proTxHash2) {
        h1 = ::SerializeHash(std::make_tuple(proTxHash1, proTxHash2, proTxHash1));
        h2 = ::SerializeHash(std::make_tuple(proTxHash1, proTxHash2, proTxHash2));
    } else {
        h1 = ::SerializeHash(std::make_tuple(proTxHash2, proTxHash1, proTxHash1));
        h2 = ::SerializeHash(std::make_tuple(proTxHash2, proTxHash1, proTxHash2));
    }
    if (h1 < h2) {
        return proTxHash1;
    }
    return proTxHash2;
}

Uint256HashSet GetQuorumConnections(const Consensus::LLMQParams& llmqParams, const CSporkManager& sporkman,
                                    const UtilParameters& util_params, const uint256& forMember, bool onlyOutbound)
{
    if (IsAllMembersConnectedEnabled(llmqParams.type, sporkman)) {
        auto mns = GetAllQuorumMembers(llmqParams.type, util_params);
        Uint256HashSet result;

        for (const auto& dmn : mns) {
            if (dmn->proTxHash == forMember) {
                continue;
            }
            // Determine which of the two MNs (forMember vs dmn) should initiate the outbound connection and which
            // one should wait for the inbound connection. We do this in a deterministic way, so that even when we
            // end up with both connecting to each other, we know which one to disconnect
            uint256 deterministicOutbound = DeterministicOutboundConnection(forMember, dmn->proTxHash);
            if (!onlyOutbound || deterministicOutbound == dmn->proTxHash) {
                result.emplace(dmn->proTxHash);
            }
        }
        return result;
    }
    return GetQuorumRelayMembers(llmqParams, util_params, forMember, onlyOutbound);
}

Uint256HashSet GetQuorumRelayMembers(const Consensus::LLMQParams& llmqParams, const UtilParameters& util_params,
                                     const uint256& forMember, bool onlyOutbound)
{
    auto mns = GetAllQuorumMembers(llmqParams.type, util_params);
    Uint256HashSet result;

    auto calcOutbound = [&](size_t i, const uint256& proTxHash) {
        // Relay to nodes at indexes (i+2^k)%n, where
        //   k: 0..max(1, floor(log2(n-1))-1)
        //   n: size of the quorum/ring
        Uint256HashSet r{};
        if (mns.size() == 1) {
            // No outbound connections are needed when there is one MN only.
            // Also note that trying to calculate results via the algorithm below
            // would result in an endless loop.
            return r;
        }
        int gap = 1;
        int gap_max = static_cast<int>(mns.size()) - 1;
        int k = 0;
        while ((gap_max >>= 1) || k <= 1) {
            size_t idx = (i + gap) % mns.size();
            // It doesn't matter if this node is going to be added to the resulting set or not,
            // we should always bump the gap and the k (step count) regardless.
            // Refusing to bump the gap results in an incomplete set in the best case scenario
            // (idx won't ever change again once we hit `==`). Not bumping k guarantees an endless
            // loop when the first or the second node we check is the one that should be skipped
            // (k <= 1 forever).
            gap <<= 1;
            k++;
            const auto& otherDmn = mns[idx];
            if (otherDmn->proTxHash == proTxHash) {
                continue;
            }
            r.emplace(otherDmn->proTxHash);
        }
        return r;
    };

    for (const auto i : util::irange(mns.size())) {
        const auto& dmn = mns[i];
        if (dmn->proTxHash == forMember) {
            auto r = calcOutbound(i, dmn->proTxHash);
            result.insert(r.begin(), r.end());
        } else if (!onlyOutbound) {
            auto r = calcOutbound(i, dmn->proTxHash);
            if (r.count(forMember)) {
                result.emplace(dmn->proTxHash);
            }
        }
    }

    return result;
}

std::unordered_set<size_t> CalcDeterministicWatchConnections(Consensus::LLMQType llmqType,
                                                             gsl::not_null<const CBlockIndex*> pQuorumBaseBlockIndex,
                                                             size_t memberCount, size_t connectionCount)
{
    static const uint256 qwatchConnectionSeed = GetRandHash();

    std::unordered_set<size_t> result;
    uint256 rnd = qwatchConnectionSeed;
    for ([[maybe_unused]] const auto _ : util::irange(connectionCount)) {
        rnd = ::SerializeHash(std::make_pair(rnd, std::make_pair(llmqType, pQuorumBaseBlockIndex->GetBlockHash())));
        result.emplace(rnd.GetUint64(0) % memberCount);
    }
    return result;
}

} // namespace utils
} // namespace llmq
