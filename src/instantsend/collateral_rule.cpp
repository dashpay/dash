// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/collateral_rule.h>

#include <chain.h>
#include <chainlock/chainlock.h>
#include <crypto/common.h>
#include <evo/deterministicmns.h>
#include <evo/evodb.h>
#include <evo/snapshot_types.h>
#include <evo/specialtxman.h>
#include <hash.h>
#include <instantsend/instantsend.h>
#include <pqmn/deployment.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <validation.h>

#include <algorithm>
#include <atomic>
#include <optional>
#include <set>

namespace instantsend {

uint32_t CollateralEpoch(const COutPoint& collateral, bool era)
{
    const uint256 hash{::SerializeHash(collateral)};
    return EventEpoch(EVENT_RULE_COLLATERAL, era, ReadLE32(hash.begin()) & EPOCH_EVENT_VALUE_MASK);
}

const CBlockIndex* FinalBlock(const CBlockIndex* tip, const CBlockIndex* best_chainlocked, bool chainlocks_on, int keep_depth)
{
    const CBlockIndex* final_block{chainlocks_on || tip == nullptr ? nullptr : tip->GetAncestor(tip->nHeight - keep_depth)};
    if (best_chainlocked != nullptr && (final_block == nullptr || best_chainlocked->nHeight > final_block->nHeight)) {
        final_block = best_chainlocked;
    }
    return final_block;
}

namespace {
//! Whether pqai is active at the tip the views were last made at: Admits() is asked without chain access
struct CollateralRuleState {
    std::atomic<bool> active{false};
};

class CollateralLockRule final : public LockEpochRule
{
    const ChainstateManager& m_chainman;
    const LockRules& m_rules;
    const std::shared_ptr<CollateralRuleState> m_state;

public:
    CollateralLockRule(const ChainstateManager& chainman, const LockRules& rules, std::shared_ptr<CollateralRuleState> state) :
        m_chainman{chainman}, m_rules{rules}, m_state{std::move(state)}
    {
    }

    bool CanGiveEpochs() const override { return m_chainman.GetConsensus().PqmnCanActivate(); }
    //! (before pqai is active a lock of these epochs is dropped unscored, as develop drops it)
    bool Admits(uint32_t epoch) const override
    {
        return IsEventEpoch(epoch) && EventEpochRule(epoch) == EVENT_RULE_COLLATERAL && m_state->active.load();
    }

    bool Binds(const InstantSendLock& lock, const CBlockIndex* pindexPrev) const override EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        if (pindexPrev == nullptr) return true;
        try {
            const auto binds_nothing{m_chainman.ActiveChainstate().m_special_tx.LockBindsNothingFilter(pindexPrev)};
            return !(binds_nothing && std::ranges::any_of(lock.inputs, binds_nothing));
        } catch (const evo::LocalStateError&) {
            // (a block below the base of a snapshot chainstate: the rule has no say)
            return true;
        } catch (const EvoDbMissingStateError&) {
            return true;
        }
    }

    std::optional<std::vector<EpochCandidate>> SignEpochs(const CTransaction& tx, const CBlockIndex* tip) const override
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        if (tip == nullptr || !IsPqmnActiveAfter(tip, m_chainman)) return std::nullopt;
        const auto list{m_chainman.ActiveChainstate().m_special_tx.DeterministicMNManager().GetListForBlock(tip)};
        std::vector<COutPoint> collaterals;
        for (const auto& in : tx.vin) {
            if (list.GetMNByCollateral(in.prevout) != nullptr) collaterals.push_back(in.prevout);
        }
        if (collaterals.empty()) return std::nullopt;
        // (a lock of one collateral's epoch would keep it live on inputs that another's address released)
        if (collaterals.size() > 1) return std::vector<EpochCandidate>{};
        return std::vector{EpochCandidate{CollateralEpoch(collaterals.front(), m_rules.Era(tip) != 0), {}}};
    }
};

class CollateralForgetView final : public ForgetView
{
public:
    //! Collaterals a lock with which binds nothing after the final block, or after the tip
    std::set<COutPoint> m_nothing_after_final;
    std::set<COutPoint> m_nothing_after_tip;
    //! Collaterals whose address a block above the final block ended in force
    std::set<COutPoint> m_ended_above_final;
    //! The transactions of blocks above the final block that spent a collateral whose address was in force
    std::set<uint256> m_spent_above_final;
    //! The epochs of collaterals a lock with which may still bind
    std::set<uint32_t> m_live;

    bool Forgotten(const InstantSendLock& lock) const override
    {
        // (the lock of a transaction that spent a collateral above the final block is kept until
        // the final block covers that block: ChainLock signers wait for it)
        return !m_spent_above_final.contains(lock.txid) &&
               std::ranges::any_of(lock.inputs, [&](const COutPoint& in) { return m_nothing_after_final.contains(in); });
    }
    bool BindsNext(const InstantSendLock& lock) const override
    {
        return std::ranges::none_of(lock.inputs, [&](const COutPoint& in) { return m_nothing_after_tip.contains(in); });
    }
    //! (the kept lock of such a spend is of the transaction the chain holds: it settles it for the ChainLock of its block)
    bool SettlesForChainLock(const InstantSendLock& lock) const override
    {
        return m_spent_above_final.contains(lock.txid) || BindsNext(lock);
    }
    bool CanForgetAnything() const override { return !m_nothing_after_final.empty(); }
    std::optional<uint256> ForgetState() const override
    {
        HashWriter hasher{};
        for (const COutPoint& collateral : m_nothing_after_final) hasher << collateral;
        for (const uint256& txid : m_spent_above_final) hasher << txid;
        return hasher.GetHash();
    }
    //! (an event epoch of another rule may have the value of one of these: liveness alone says which are not)
    bool EpochForgotten(uint32_t epoch) const override { return false; }
    //! (one epoch per collateral: listed by none, asked of one at a time)
    std::vector<uint32_t> LiveEpochs() const override { return {}; }
    bool EpochLive(uint32_t epoch) const override { return m_live.contains(epoch); }
    uint256 SigningState() const override
    {
        HashWriter hasher{};
        for (const uint32_t epoch : m_live) hasher << epoch;
        return hasher.GetHash();
    }
};

class CollateralForgetRule final : public ForgetRule
{
    const ChainstateManager& m_chainman;
    const chainlock::Chainlocks& m_chainlocks;
    const std::shared_ptr<CollateralRuleState> m_state;

public:
    CollateralForgetRule(const ChainstateManager& chainman, const chainlock::Chainlocks& chainlocks,
                         std::shared_ptr<CollateralRuleState> state) :
        m_chainman{chainman}, m_chainlocks{chainlocks}, m_state{std::move(state)}
    {
    }

    std::unique_ptr<const ForgetView> MakeView(const CBlockIndex* tip, const CBlockIndex* best_chainlocked) const override
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        auto view{std::make_unique<CollateralForgetView>()};
        m_state->active = tip != nullptr && IsPqmnActiveAfter(tip, m_chainman);
        if (tip == nullptr) return view;
        const Consensus::Params& consensus{m_chainman.GetConsensus()};
        CDeterministicMNManager& dmnman{m_chainman.ActiveChainstate().m_special_tx.DeterministicMNManager()};
        const bool chainlocks_on{m_chainlocks.IsEnabled() && tip->pprev != nullptr &&
                                 tip->pprev->nHeight >= consensus.DIP0008Height};
        const CBlockIndex* const final_block{FinalBlock(tip, best_chainlocked, chainlocks_on, consensus.nInstantSendKeepLock)};

        // The records of the blocks of this chain that ended an address in force
        std::set<COutPoint> ended_up_to_final;
        for (const auto& [collateral, ends] : dmnman.GetLockEnds()) {
            for (const auto& [height, hash] : ends) {
                const CBlockIndex* const ancestor{height <= tip->nHeight ? tip->GetAncestor(height) : nullptr};
                if (ancestor == nullptr || ancestor->GetBlockHash() != hash) continue;
                if (final_block != nullptr && height <= final_block->nHeight) {
                    ended_up_to_final.insert(collateral);
                    continue;
                }
                view->m_ended_above_final.insert(collateral);
                if (tip->nHeight - height >= MAX_UNSETTLED_BLOCKS_READ) continue;
                if (CBlock block; m_chainman.m_blockman.ReadBlockFromDisk(block, *ancestor)) {
                    for (const auto& tx : block.vtx) {
                        if (std::ranges::any_of(tx->vin, [&](const CTxIn& in) { return in.prevout == collateral; })) {
                            view->m_spent_above_final.insert(tx->GetHash());
                        }
                    }
                }
            }
        }
        for (const auto& collateral : ended_up_to_final) view->m_ended_above_final.erase(collateral);

        // As CSpecialTxProcessor::LockBindsNothingFilter() of the final block and of the tip
        const auto nothing_after = [&](const CBlockIndex* pindex, std::set<COutPoint>& nothing, bool with_above) {
            if (pindex == nullptr || !IsPqmnActiveAfter(pindex, m_chainman)) return;
            dmnman.GetListForBlock(pindex).ForEachMN(/*onlyValid=*/false, [&](const auto& dmn) {
                if (dmn.pdmnState->pq.IsLockInForceAt(pindex->nHeight + 1, consensus.pqmn.lockDelayBlocks)) {
                    nothing.insert(dmn.collateralOutpoint);
                }
            });
            nothing.insert(ended_up_to_final.begin(), ended_up_to_final.end());
            if (with_above) nothing.insert(view->m_ended_above_final.begin(), view->m_ended_above_final.end());
        };
        nothing_after(final_block, view->m_nothing_after_final, /*with_above=*/false);
        nothing_after(tip, view->m_nothing_after_tip, /*with_above=*/true);

        // An epoch is live while a collateral of it may have a lock that binds after the final block:
        // every collateral listed at a block from the final block to the tip (one spent above the
        // final block was listed at the block before), with or without an address. (With no final
        // block yet, from as deep as a block's transactions are read.)
        const int lowest{final_block != nullptr ? final_block->nHeight : std::max(0, tip->nHeight - MAX_UNSETTLED_BLOCKS_READ)};
        for (const CBlockIndex* pindex{tip}; pindex != nullptr && pindex->nHeight >= lowest; pindex = pindex->pprev) {
            dmnman.GetListForBlock(pindex).ForEachMN(/*onlyValid=*/false, [&](const auto& dmn) {
                if (!view->m_nothing_after_final.contains(dmn.collateralOutpoint)) {
                    view->m_live.insert(CollateralEpoch(dmn.collateralOutpoint, /*era=*/false));
                    view->m_live.insert(CollateralEpoch(dmn.collateralOutpoint, /*era=*/true));
                }
            });
        }
        return view;
    }
};
} // namespace

void RegisterCollateralLockRule(llmq::CInstantSendManager& isman, const ChainstateManager& chainman,
                                const chainlock::Chainlocks& chainlocks)
{
    if (!chainman.GetConsensus().PqmnCanActivate()) return;
    auto state{std::make_shared<CollateralRuleState>()};
    isman.Rules().Register(std::make_shared<CollateralLockRule>(chainman, isman.Rules(), state),
                           std::make_shared<CollateralForgetRule>(chainman, chainlocks, state));
    isman.EpochRulesChanged();
}
} // namespace instantsend
