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

/** What the rule decided at one tip and ChainLock, by the same functions as LockBinds and LockForgotten */
struct RetirementView final : instantsend::ForgetView {
    RetirementState state;
    std::optional<int> chainlocked_height;
    //! The heights of the cycle blocks of the active chain from `retirement_height - grace` on, by hash
    Uint256HashMap<int> cycles;
    int retirement_grace{0};
    uint256 signing_state;

    bool Forgotten(const instantsend::InstantSendLock& lock) const override
    {
        return LockForgotten(state, lock.epoch, chainlocked_height);
    }
    bool BindsNext(const instantsend::InstantSendLock& lock) const override
    {
        const auto it{cycles.find(lock.cycleHash)};
        return LockBinds(state, lock.epoch, it != cycles.end() ? std::optional{it->second} : std::nullopt, retirement_grace);
    }
    bool EpochForgotten(uint32_t epoch) const override
    {
        return LockForgotten(state, epoch, chainlocked_height);
    }
    std::vector<uint32_t> LiveEpochs() const override { return {instantsend::EPOCH_ECDSA_RETIREMENT}; }
    uint256 SigningState() const override { return signing_state; }
};
} // namespace

bool RetirementLockRule::CanGiveEpochs() const { return ArePQOutputsKnown(); }

bool RetirementLockRule::Admits(uint32_t epoch) const { return epoch == instantsend::EPOCH_ECDSA_RETIREMENT; }

bool RetirementLockRule::Binds(const instantsend::InstantSendLock& lock, const CBlockIndex* pindexPrev) const
{
    AssertLockHeld(::cs_main);
    return pindexPrev == nullptr || ISLockBindsBlockAfter(lock, pindexPrev, Chainman());
}

std::vector<instantsend::EpochCandidate> RetirementLockRule::SignEpochs(const CTransaction& tx, const CBlockIndex* tip) const
{
    AssertLockHeld(::cs_main);
    if (tip == nullptr) return {};
    RetirementState state;
    try {
        state = GetPQRetirementState(tip, Chainman());
    } catch (const evo::LocalStateError&) {
        return {};
    } catch (const EvoDbMissingStateError&) {
        return {};
    }
    if (!state.tripwire_height) return {};
    // A quorum of a cycle that began at or after the proof binds every block from here on
    const int proof_height{*state.tripwire_height};
    const int dkg_interval{DkgInterval()};
    std::vector<instantsend::EpochCandidate> candidates{
        {instantsend::EPOCH_ECDSA_RETIREMENT, [tip, proof_height, dkg_interval](const llmq::CQuorum& quorum) {
             const auto cycle{CycleInChain(quorum, tip, dkg_interval)};
             return cycle && *cycle >= proof_height;
         }}};
    // Below the retirement any quorum's lock binds the next block, as on develop
    if (!state.ecdsa_retired) candidates.push_back({instantsend::EPOCH_DEVELOP, {}});
    return candidates;
}

bool RetirementLockRule::QuorumMaySign(uint32_t epoch, const llmq::CQuorum& quorum, const CBlockIndex* tip) const
{
    AssertLockHeld(::cs_main);
    if (tip == nullptr) return true;
    RetirementState state;
    try {
        state = GetPQRetirementState(tip, Chainman());
    } catch (const evo::LocalStateError&) {
        return true;
    } catch (const EvoDbMissingStateError&) {
        return true;
    }
    if (!state.ecdsa_retired) return true;
    // From the retirement on a lock of epoch 0 binds nothing, and one of another epoch binds only
    // if a quorum formed once the retirement was set signs it
    const auto cycle{CycleInChain(quorum, tip, DkgInterval())};
    return epoch != instantsend::EPOCH_DEVELOP && cycle && *cycle >= *state.tripwire_height;
}

std::unique_ptr<const instantsend::ForgetView> RetirementLockRule::MakeView(const CBlockIndex* tip, const CBlockIndex* best_chainlocked) const
{
    AssertLockHeld(::cs_main);
    auto view{std::make_unique<RetirementView>()};
    view->retirement_grace = Chainman().GetConsensus().nPQRetirementGrace;
    if (tip == nullptr) return view;
    try {
        view->state = GetPQRetirementState(tip, Chainman());
    } catch (const evo::LocalStateError&) {
        // (a snapshot chain state below its base, which no active tip is: the view then says
        // nothing is forgotten and every lock binds, and Binds, which would throw, is not asked)
        return view;
    } catch (const EvoDbMissingStateError&) {
        return view;
    }
    if (!view->state.tripwire_height || !view->state.retirement_height) return view;
    if (best_chainlocked != nullptr && tip->GetAncestor(best_chainlocked->nHeight) == best_chainlocked) {
        view->chainlocked_height = best_chainlocked->nHeight;
    }
    const int dkg_interval{DkgInterval()};
    const int first_cycle{std::max(0, *view->state.retirement_height - view->retirement_grace)};
    for (int h{(first_cycle + dkg_interval - 1) / dkg_interval * dkg_interval}; h <= tip->nHeight; h += dkg_interval) {
        view->cycles.emplace(tip->GetAncestor(h)->GetBlockHash(), h);
    }
    // What a masternode may sign changes with every block until the quorums of the newer cycles
    // hold the rotation, two cycles past the retirement; then with the ChainLock over it, and once
    // a cycle, for a quorum that formed only in a later one
    const bool chainlock_covers_retirement{LockForgotten(view->state, instantsend::EPOCH_DEVELOP, view->chainlocked_height)};
    const bool settled{tip->nHeight >= *view->state.retirement_height + 2 * dkg_interval};
    HashWriter hw{};
    hw << view->state.ecdsa_retired << chainlock_covers_retirement << settled;
    if (settled) {
        hw << tip->nHeight / dkg_interval;
    } else {
        hw << tip->GetBlockHash();
    }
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
