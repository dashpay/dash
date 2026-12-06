// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQSIG_LOCKRULE_H
#define BITCOIN_PQSIG_LOCKRULE_H

#include <instantsend/epochs.h>
#include <saltedhasher.h>
#include <sync.h>
#include <uint256.h>

#include <atomic>
#include <memory>

class ChainstateManager;
namespace llmq {
class CInstantSendManager;
} // namespace llmq

namespace pqsig {
/**
 * The retirement of ECDSA as a rule of InstantSend lock epochs (instantsend/epochs.h), with the
 * retirement epoch (instantsend::EPOCH_ECDSA_RETIREMENT):
 *  - with the tripwire proof in the chain, a lock of the retirement epoch is admitted, the era is
 *    1, a masternode signs every transaction under the retirement epoch and none under epoch 0,
 *    and a lock of any epoch other than 0, of any rule, is signed only by a quorum of the new era,
 *    whose cycle began at or after the proof (`retirement_height - grace`);
 *  - from the retirement on, a lock binds only if its epoch is not 0 and its quorum's cycle is in
 *    the chain at or after the proof (ISLockBindsBlockAfter);
 *  - once the best ChainLock is in the active chain at or above the retirement, every lock of a
 *    quorum of the old era is forgotten (LockForgotten).
 */
class RetirementLockRule final : public instantsend::LockEpochRule, public instantsend::ForgetRule
{
public:
    //! (the node's manager, whichever it is when asked: a test may make it anew)
    explicit RetirementLockRule(const std::unique_ptr<ChainstateManager>& chainman) : m_chainman{chainman} {}

    bool CanGiveEpochs() const override;
    bool Admits(uint32_t epoch) const override;
    bool Binds(const instantsend::InstantSendLock& lock, const CBlockIndex* pindexPrev) const override
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    std::optional<std::vector<instantsend::EpochCandidate>> SignEpochs(const CTransaction& tx, const CBlockIndex* tip) const override
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    uint8_t Era(const CBlockIndex* tip) const override EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool QuorumMaySign(uint32_t epoch, const llmq::CQuorum& quorum, const CBlockIndex* tip) const override
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    std::unique_ptr<const instantsend::ForgetView> MakeView(const CBlockIndex* tip, const CBlockIndex* best_chainlocked) const override
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_cycles_mutex, !m_covered_mutex);

private:
    const ChainstateManager& Chainman() const;
    //! The heights of the cycle blocks of tip's chain from first_cycle on, by hash
    std::shared_ptr<const Uint256HashMap<int>> CyclesFrom(int first_cycle, const CBlockIndex* tip, int dkg_interval) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_cycles_mutex);

    const std::unique_ptr<ChainstateManager>& m_chainman;
    struct Cycles {
        int first{0};
        int last_height{-1};
        uint256 last_hash;
        std::shared_ptr<const Uint256HashMap<int>> map;
    };
    //! Whether the tripwire proof is in the active chain, at the tip the views were last made at (Admits is asked without chain access)
    mutable std::atomic<bool> m_retirement_foreseen{false};
    //! The retirement block that a ChainLock in the active chain covered
    mutable Mutex m_covered_mutex;
    mutable uint256 m_covered_retirement_block GUARDED_BY(m_covered_mutex);
    mutable Mutex m_cycles_mutex;
    mutable Cycles m_cycles GUARDED_BY(m_cycles_mutex);
};

/** Registers the rule with the InstantSend manager, before it processes any lock */
void RegisterLockRule(llmq::CInstantSendManager& isman, const std::unique_ptr<ChainstateManager>& chainman);
} // namespace pqsig

#endif // BITCOIN_PQSIG_LOCKRULE_H
