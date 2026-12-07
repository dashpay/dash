// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pqsig/lockrule.h>

#include <chain.h>
#include <chainparams.h>
#include <evo/evodb.h>
#include <evo/snapshot_types.h>
#include <hash.h>
#include <instantsend/instantsend.h>
#include <llmq/quorums.h>
#include <llmq/quorumsman.h>
#include <pqsig/retirement.h>
#include <saltedhasher.h>
#include <script/solver.h>
#include <util/check.h>
#include <validation.h>

namespace pqsig {
namespace {
int DkgInterval()
{
    const auto& params = Params().GetLLMQ(Params().GetConsensus().llmqTypeDIP0024InstantSend);
    return params ? params->dkgInterval : 1;
}

//! The height of the cycle that began a quorum's DKG, if that cycle is in the chain of tip
std::optional<int> CycleInChain(const llmq::CQuorum& quorum, const CBlockIndex* tip, int dkg_interval)
{
    const CBlockIndex* const base{quorum.m_quorum_base_block_index};
    if (base == nullptr || tip == nullptr) return std::nullopt;
    const int cycle_height{base->nHeight - base->nHeight % dkg_interval};
    const CBlockIndex* const cycle{base->GetAncestor(cycle_height)};
    if (cycle == nullptr || tip->GetAncestor(cycle_height) != cycle) return std::nullopt;
    return cycle_height;
}

//! How many cycles before the tripwire proof the view knows, for the locks of their quorums (LockForgotten)
constexpr int OLD_ERA_CYCLES{4};

/** What the rule decided at one tip and ChainLock, by the same functions as LockBinds and LockForgotten */
struct RetirementView final : instantsend::ForgetView {
    RetirementState state;
    std::optional<int> chainlocked_height;
    //! The heights of the cycle blocks of the active chain from OLD_ERA_CYCLES before the proof on, by hash
    std::shared_ptr<const Uint256HashMap<int>> cycles{std::make_shared<Uint256HashMap<int>>()};
    int retirement_grace{0};
    uint256 signing_state;

    std::optional<int> CycleOf(const instantsend::InstantSendLock& lock) const
    {
        const auto it{cycles->find(lock.cycleHash)};
        return it != cycles->end() ? std::optional{it->second} : std::nullopt;
    }
    bool Forgotten(const instantsend::InstantSendLock& lock) const override
    {
        return LockForgotten(state, lock.epoch, CycleOf(lock), chainlocked_height);
    }
    bool BindsNext(const instantsend::InstantSendLock& lock) const override
    {
        return LockBinds(state, lock.epoch, CycleOf(lock), retirement_grace);
    }
    bool EpochForgotten(uint32_t epoch) const override
    {
        return LockForgotten(state, epoch, std::nullopt, chainlocked_height);
    }
    std::vector<uint32_t> LiveEpochs() const override { return {instantsend::EPOCH_ECDSA_RETIREMENT}; }
    uint256 SigningState() const override { return signing_state; }
    bool CanForgetAnything() const override { return LockForgotten(state, instantsend::EPOCH_DEVELOP, std::nullopt, chainlocked_height); }
    std::optional<uint256> ForgetState() const override
    {
        // (what is forgotten is fixed once the best ChainLock covers the retirement)
        return uint256{CanForgetAnything() ? uint8_t{1} : uint8_t{0}};
    }
};

std::optional<RetirementState> StateAt(const CBlockIndex* tip, const ChainstateManager& chainman) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    if (tip == nullptr) return std::nullopt;
    try {
        return GetPQRetirementState(tip, chainman);
    } catch (const evo::LocalStateError&) {
        // (a snapshot chain state below its base, which no active tip is)
        return std::nullopt;
    } catch (const EvoDbMissingStateError&) {
        return std::nullopt;
    }
}
} // namespace

bool RetirementLockRule::CanGiveEpochs() const { return ArePQOutputsKnown(); }

bool RetirementLockRule::Admits(uint32_t epoch) const
{
    // (before the proof no masternode signs under the retirement epoch: such a lock is not taken,
    // as a version 2 lock is not on develop)
    return epoch == instantsend::EPOCH_ECDSA_RETIREMENT && m_retirement_foreseen.load();
}

bool RetirementLockRule::Binds(const instantsend::InstantSendLock& lock, const CBlockIndex* pindexPrev) const
{
    AssertLockHeld(::cs_main);
    return pindexPrev == nullptr || ISLockBindsBlockAfter(lock, pindexPrev, Chainman());
}

std::optional<std::vector<instantsend::EpochCandidate>> RetirementLockRule::SignEpochs(const CTransaction& tx, const CBlockIndex* tip) const
{
    AssertLockHeld(::cs_main);
    const auto state{StateAt(tip, Chainman())};
    if (!state || !state->tripwire_height) return std::nullopt;
    // From the proof on no lock of epoch 0 is signed: an input whose quorum under the retirement
    // epoch formed before the proof waits for one that formed after it (QuorumMaySign)
    return std::vector<instantsend::EpochCandidate>{{instantsend::EPOCH_ECDSA_RETIREMENT, {}}};
}

uint8_t RetirementLockRule::Era(const CBlockIndex* tip) const
{
    AssertLockHeld(::cs_main);
    const auto state{StateAt(tip, Chainman())};
    return state && state->tripwire_height ? 1 : 0;
}

bool RetirementLockRule::QuorumMaySign(uint32_t epoch, const llmq::CQuorum& quorum, const CBlockIndex* tip) const
{
    AssertLockHeld(::cs_main);
    const auto state{StateAt(tip, Chainman())};
    if (!state || !state->tripwire_height) return true;
    // From the proof on a lock of epoch 0 is not signed, and one of another epoch, of whichever
    // rule, only by a quorum of the new era: one whose cycle began at or after the proof, which
    // binds once ECDSA is retired
    const auto cycle{CycleInChain(quorum, tip, DkgInterval())};
    return epoch != instantsend::EPOCH_DEVELOP && cycle && *cycle >= *state->tripwire_height;
}

std::shared_ptr<const Uint256HashMap<int>> RetirementLockRule::CyclesFrom(int first_cycle, const CBlockIndex* tip, int dkg_interval) const
{
    AssertLockHeld(::cs_main);
    // (extended cycle by cycle: walked anew only when the chain left the last cycle it knew)
    LOCK(m_cycles_mutex);
    const CBlockIndex* const known{m_cycles.map && m_cycles.first == first_cycle ? tip->GetAncestor(m_cycles.last_height) : nullptr};
    const bool extends{known != nullptr && known->GetBlockHash() == m_cycles.last_hash};
    const int from{extends ? m_cycles.last_height + dkg_interval : first_cycle};
    if (extends && from > tip->nHeight) return m_cycles.map;
    auto map{extends ? std::make_shared<Uint256HashMap<int>>(*m_cycles.map) : std::make_shared<Uint256HashMap<int>>()};
    Cycles cycles{first_cycle, extends ? m_cycles.last_height : -1, extends ? m_cycles.last_hash : uint256{}, map};
    for (int h{from}; h <= tip->nHeight; h += dkg_interval) {
        cycles.last_height = h;
        cycles.last_hash = tip->GetAncestor(h)->GetBlockHash();
        map->emplace(cycles.last_hash, h);
    }
    m_cycles = std::move(cycles);
    return map;
}

std::unique_ptr<const instantsend::ForgetView> RetirementLockRule::MakeView(const CBlockIndex* tip, const CBlockIndex* best_chainlocked) const
{
    AssertLockHeld(::cs_main);
    auto view{std::make_unique<RetirementView>()};
    view->retirement_grace = Chainman().GetConsensus().nPQRetirementGrace;
    // (with no state, the view says nothing is forgotten and every lock binds, and Binds, which
    // would throw, is not asked)
    const auto state{StateAt(tip, Chainman())};
    if (!state) return view;
    view->state = *state;
    m_retirement_foreseen = view->state.tripwire_height.has_value();
    if (!view->state.tripwire_height || !view->state.retirement_height) return view;
    // (a ChainLock over the retirement stays so while a newer one's block is not connected yet,
    // and what was forgotten stays forgotten, as long as the chain holds the block it covered)
    const CBlockIndex* const retirement_block{tip->GetAncestor(*view->state.retirement_height)};
    LOCK(m_covered_mutex);
    if (best_chainlocked != nullptr && tip->GetAncestor(best_chainlocked->nHeight) == best_chainlocked) {
        view->chainlocked_height = best_chainlocked->nHeight;
        if (retirement_block != nullptr && best_chainlocked->nHeight >= retirement_block->nHeight) {
            m_covered_retirement_block = retirement_block->GetBlockHash();
        }
    } else if (retirement_block != nullptr && retirement_block->GetBlockHash() == m_covered_retirement_block) {
        view->chainlocked_height = *view->state.retirement_height;
    }
    const int dkg_interval{DkgInterval()};
    const int proof_cycle{*view->state.tripwire_height / dkg_interval * dkg_interval};
    view->cycles = CyclesFrom(std::max(0, proof_cycle - OLD_ERA_CYCLES * dkg_interval), tip, dkg_interval);
    // What a masternode may sign changes with the retirement, with the ChainLock over it, and
    // once a cycle, when the quorums of its commitments may sign (a quorum that formed only then
    // may let an input be signed that waited for one)
    const auto& llmq_params{Params().GetLLMQ(Params().GetConsensus().llmqTypeDIP0024InstantSend)};
    const int active_from{(llmq_params ? llmq_params->dkgMiningWindowEnd : 0) + llmq::SIGN_HEIGHT_OFFSET};
    const int quorums_of_cycle{tip->nHeight >= active_from ? (tip->nHeight - active_from) / dkg_interval : -1};
    // (from a ChainLock over the block before the retirement on, a mined transaction is locked after the fact)
    const bool retroactive{view->chainlocked_height && *view->chainlocked_height >= *view->state.retirement_height - 1};
    HashWriter hw{};
    hw << view->state.ecdsa_retired << view->CanForgetAnything() << retroactive << quorums_of_cycle;
    view->signing_state = hw.GetHash();
    return view;
}

const ChainstateManager& RetirementLockRule::Chainman() const { return *Assert(m_chainman); }

void RegisterLockRule(llmq::CInstantSendManager& isman, const std::unique_ptr<ChainstateManager>& chainman)
{
    const auto rule{std::make_shared<RetirementLockRule>(chainman)};
    isman.Rules().Register(rule, rule);
    isman.EpochRulesChanged();
}
} // namespace pqsig
