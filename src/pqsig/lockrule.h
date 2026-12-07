// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_PQSIG_LOCKRULE_H
#define BITCOIN_PQSIG_LOCKRULE_H

#include <instantsend/epochs.h>

#include <memory>

class ChainstateManager;
namespace llmq {
class CInstantSendManager;
} // namespace llmq

namespace pqsig {
/**
 * The retirement of ECDSA as a rule of InstantSend lock epochs (instantsend/epochs.h), with the
 * retirement epoch (instantsend::EPOCH_ECDSA_RETIREMENT):
 *  - with the tripwire proof in the chain, a masternode signs under the retirement epoch with a
 *    quorum whose cycle began at or after `retirement_height - grace`, and otherwise, below the
 *    retirement only, under epoch 0;
 *  - from the retirement on, a lock binds only if its epoch is not 0 and its quorum's cycle is in
 *    the chain at or after `retirement_height - grace` (ISLockBindsBlockAfter), and a lock of
 *    any epoch other than 0 is signed only by such a quorum;
 *  - once the best ChainLock is in the active chain at or above the retirement, every lock of
 *    epoch 0 is forgotten.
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
    std::vector<instantsend::EpochCandidate> SignEpochs(const CTransaction& tx, const CBlockIndex* tip) const override
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool QuorumMaySign(uint32_t epoch, const llmq::CQuorum& quorum, const CBlockIndex* tip) const override
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    std::unique_ptr<const instantsend::ForgetView> MakeView(const CBlockIndex* tip, const CBlockIndex* best_chainlocked) const override
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

private:
    const ChainstateManager& Chainman() const;
    const std::unique_ptr<ChainstateManager>& m_chainman;
};

/** Registers the rule with the InstantSend manager, before it processes any lock */
void RegisterLockRule(llmq::CInstantSendManager& isman, const std::unique_ptr<ChainstateManager>& chainman);
} // namespace pqsig

#endif // BITCOIN_PQSIG_LOCKRULE_H
