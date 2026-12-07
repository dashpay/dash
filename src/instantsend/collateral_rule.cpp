// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <instantsend/collateral_rule.h>

#include <chain.h>
#include <chainlock/chainlock.h>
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
#include <optional>
#include <set>

namespace instantsend {

const CBlockIndex* FinalBlock(const CBlockIndex* tip, const CBlockIndex* best_chainlocked, bool chainlocks_on, int keep_depth)
{
    const CBlockIndex* final_block{chainlocks_on || tip == nullptr ? nullptr : tip->GetAncestor(tip->nHeight - keep_depth)};
    if (best_chainlocked != nullptr && (final_block == nullptr || best_chainlocked->nHeight > final_block->nHeight)) {
        final_block = best_chainlocked;
    }
    return final_block;
}

namespace {
//! Gives no epoch and admits none: its locks are develop's, of epoch 0. Its say is which of them bind.
class CollateralLockRule final : public LockEpochRule
{
    const ChainstateManager& m_chainman;

public:
    explicit CollateralLockRule(const ChainstateManager& chainman) : m_chainman{chainman} {}

    //! (so that its views count where pqai can activate: it gives no epoch)
    bool CanGiveEpochs() const override { return m_chainman.GetConsensus().PqmnCanActivate(); }
    bool Admits(uint32_t epoch) const override { return false; }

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
};

class CollateralForgetView final : public ForgetView
{
public:
    //! Collaterals a lock with which binds nothing after the final block, or after the tip
    std::set<COutPoint> m_nothing_after_final;
    std::set<COutPoint> m_nothing_after_tip;
    //! The transactions of blocks above the final block that spent a collateral whose address was in force
    std::set<uint256> m_spent_above_final;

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
    bool EpochForgotten(uint32_t epoch) const override { return false; }
    std::vector<uint32_t> LiveEpochs() const override { return {}; }
    bool EpochLive(uint32_t epoch) const override { return false; }
    bool CanForgetAnything() const override { return !m_nothing_after_final.empty(); }
    std::optional<uint256> ForgetState() const override
    {
        HashWriter hasher{};
        for (const COutPoint& collateral : m_nothing_after_final) hasher << collateral;
        for (const uint256& txid : m_spent_above_final) hasher << txid;
        return hasher.GetHash();
    }
};

class CollateralForgetRule final : public ForgetRule
{
    const ChainstateManager& m_chainman;
    const chainlock::Chainlocks& m_chainlocks;

public:
    CollateralForgetRule(const ChainstateManager& chainman, const chainlock::Chainlocks& chainlocks) :
        m_chainman{chainman}, m_chainlocks{chainlocks}
    {
    }

    std::unique_ptr<const ForgetView> MakeView(const CBlockIndex* tip, const CBlockIndex* best_chainlocked) const override
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        // Before pqai is active no lock binds nothing by this rule; during initial block download no
        // lock is signed or taken, and the view of the first block after it is made in full
        if (tip == nullptr || !IsPqmnActiveAfter(tip, m_chainman) || m_chainman.IsInitialBlockDownload()) {
            return std::make_unique<CollateralForgetView>();
        }
        try {
            return MakeActiveView(tip, best_chainlocked);
        } catch (const evo::LocalStateError&) {
        } catch (const EvoDbMissingStateError&) {
        }
        // (a list below the base of a snapshot chainstate: a view that forgets nothing, as Binds() has no say there)
        return std::make_unique<CollateralForgetView>();
    }

private:
    std::unique_ptr<const ForgetView> MakeActiveView(const CBlockIndex* tip, const CBlockIndex* best_chainlocked) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        auto view{std::make_unique<CollateralForgetView>()};
        const Consensus::Params& consensus{m_chainman.GetConsensus()};
        CDeterministicMNManager& dmnman{m_chainman.ActiveChainstate().m_special_tx.DeterministicMNManager()};
        const bool chainlocks_on{m_chainlocks.IsEnabled() && tip->pprev != nullptr &&
                                 tip->pprev->nHeight >= consensus.DIP0008Height};
        const CBlockIndex* const final_block{FinalBlock(tip, best_chainlocked, chainlocks_on, consensus.nInstantSendKeepLock)};

        // The records of the blocks of this chain that ended an address in force
        std::set<COutPoint> ended_up_to_final;
        std::set<COutPoint> ended_above_final;
        for (const auto& [collateral, ends] : dmnman.GetLockEnds()) {
            for (const auto& [height, hash] : ends) {
                const CBlockIndex* const ancestor{height <= tip->nHeight ? tip->GetAncestor(height) : nullptr};
                if (ancestor == nullptr || ancestor->GetBlockHash() != hash) continue;
                if (final_block != nullptr && height <= final_block->nHeight) {
                    ended_up_to_final.insert(collateral);
                    continue;
                }
                ended_above_final.insert(collateral);
                // (the spending transaction, from the blocks that are read for unsettled transactions)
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
        for (const auto& collateral : ended_up_to_final) ended_above_final.erase(collateral);

        // As CSpecialTxProcessor::LockBindsNothingFilter() of the final block and of the tip
        const auto nothing_after = [&](const CBlockIndex* pindex, std::set<COutPoint>& nothing, bool with_above) {
            if (pindex == nullptr || !IsPqmnActiveAfter(pindex, m_chainman)) return;
            dmnman.GetListForBlock(pindex).ForEachMN(/*onlyValid=*/false, [&](const auto& dmn) {
                if (dmn.pdmnState->pq.IsLockInForceAt(pindex->nHeight + 1, consensus.pqmn.lockDelayBlocks)) {
                    nothing.insert(dmn.collateralOutpoint);
                }
            });
            nothing.insert(ended_up_to_final.begin(), ended_up_to_final.end());
            if (with_above) nothing.insert(ended_above_final.begin(), ended_above_final.end());
        };
        try {
            nothing_after(final_block, view->m_nothing_after_final, /*with_above=*/false);
        } catch (const evo::LocalStateError&) {
            // A final block below the base of a snapshot chainstate: nothing is forgotten until it is above
        } catch (const EvoDbMissingStateError&) {
        }
        nothing_after(tip, view->m_nothing_after_tip, /*with_above=*/true);
        return view;
    }
};
} // namespace

void RegisterCollateralLockRule(llmq::CInstantSendManager& isman, const ChainstateManager& chainman,
                                const chainlock::Chainlocks& chainlocks)
{
    if (!chainman.GetConsensus().PqmnCanActivate()) return;
    isman.Rules().Register(std::make_shared<CollateralLockRule>(chainman),
                           std::make_shared<CollateralForgetRule>(chainman, chainlocks));
    isman.EpochRulesChanged();
}
} // namespace instantsend
