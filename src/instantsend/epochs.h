// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_EPOCHS_H
#define BITCOIN_INSTANTSEND_EPOCHS_H

#include <instantsend/lock.h>
#include <kernel/cs_main.h>
#include <sync.h>
#include <threadsafety.h>

#include <algorithm>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

class CBlockIndex;
class CTransaction;
namespace llmq {
class CQuorum;
} // namespace llmq

/**
 * The rules that give InstantSend locks epochs (see instantsend/lock.h). With no rule registered,
 * or none that can give a lock an epoch on this chain, every answer here is develop's: a version 2
 * lock is refused as any unknown version is, and every lock binds.
 *
 * Nothing a rule answers may depend on the order in which this node received locks, blocks and
 * ChainLocks: a rule sees the chain, the best ChainLock and the lock, and nothing else. A rule is
 * called with no lock of this file held, from any thread, at times with cs_main and the mempool's
 * lock held: it takes neither, nor any lock taken after them.
 *
 * Every stored lock that binds a block binds it, of whichever epoch: two locks of two epochs for
 * two transactions that spend one input keep both out of the blocks they bind. A node holds such
 * a lock whether or not it has its transaction (NetInstantSend::ProcessInstantSendLock), so which
 * locks it holds does not depend on the order in which locks and transactions reached it. No
 * masternode votes on an input in one epoch while it holds a vote on it in another whose votes
 * count.
 *
 * A forgotten lock is deleted by itself, never with the locks that build on it: those bind by
 * their own standing. A lock that a ChainLocked block overrides goes with every lock that builds
 * on it, of every epoch, as on develop: the ChainLock decides that for every node that holds it,
 * and none of those transactions can be mined on its chain.
 *
 * A wallet keeps a transaction it once saw locked as locked (CWallet::IsTxLockedByInstantSend):
 * a rule under which a lock can stop binding has the wallet look again.
 */
namespace instantsend {

/** An epoch a masternode may sign a transaction under, and which quorums may sign it */
struct EpochCandidate {
    uint32_t epoch{EPOCH_DEVELOP};
    //! Whether the quorum selected for a request id of this epoch may sign it (empty: any)
    std::function<bool(const llmq::CQuorum&)> quorum_ok;
};

/** What a rule decided at one tip and ChainLock: asked without chain access */
class ForgetView
{
public:
    virtual ~ForgetView() = default;
    /**
     * Whether the lock is forgotten: it binds nothing on every chain that extends the best ChainLock
     * (LockEpochRule::Binds is false for it there). A forgotten lock counts as absent and is deleted.
     */
    virtual bool Forgotten(const InstantSendLock& lock) const = 0;
    /** Whether the lock binds the block built on the tip: LockEpochRule::Binds at the tip, always */
    virtual bool BindsNext(const InstantSendLock& lock) const = 0;
    /** Whether every lock of this epoch is forgotten */
    virtual bool EpochForgotten(uint32_t epoch) const = 0;
    /** The fixed epochs other than 0 whose votes still count (those a rule's view can list) */
    virtual std::vector<uint32_t> LiveEpochs() const = 0;
    /** Whether a vote in this epoch other than 0 still counts: a masternode votes on no input in another epoch for another transaction while it does. Must be cheap. */
    virtual bool EpochLive(uint32_t epoch) const
    {
        const auto live{LiveEpochs()};
        return std::find(live.begin(), live.end(), epoch) != live.end();
    }
    /** Changes when what a masternode may sign could have changed: it then tries every unlocked transaction again */
    virtual uint256 SigningState() const { return {}; }
    /**
     * Whether the lock settles its transaction for a ChainLock of a block that holds it: the
     * ChainLock signer asks this, and only it. BindsNext unless the rule keeps a lock that no
     * longer binds for that purpose.
     */
    virtual bool SettlesForChainLock(const InstantSendLock& lock) const { return BindsNext(lock); }
    /** Whether Forgotten may be true for any lock: if not, the stored locks are not scanned for forgotten ones */
    virtual bool CanForgetAnything() const { return true; }
    /**
     * Changes whenever a lock this rule did not forget may be forgotten (nothing: at every view).
     * The stored locks are scanned for forgotten ones at start and when it changes: a lock that is
     * forgotten on arrival is not stored.
     */
    virtual std::optional<uint256> ForgetState() const { return std::nullopt; }
};

/** Which stored locks are forgotten: a function of the active chain, the best ChainLock and the lock */
class ForgetRule
{
public:
    virtual ~ForgetRule() = default;
    /** best_chainlocked is the best ChainLocked block if it is in the active chain, else nullptr */
    virtual std::unique_ptr<const ForgetView> MakeView(const CBlockIndex* tip, const CBlockIndex* best_chainlocked) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main) = 0;
};

/** Which locks bind which block, which epochs exist, and which epoch a masternode signs under */
class LockEpochRule
{
public:
    virtual ~LockEpochRule() = default;
    /** Whether this rule can give any lock an epoch on this chain (its deployment can activate). Asked without chain access. */
    virtual bool CanGiveEpochs() const = 0;
    /**
     * Whether this rule can give a lock this epoch on this chain. Asked without chain access. A rule
     * admits only fixed epochs it owns and event epochs of its own rule id (EventEpochRule).
     */
    virtual bool Admits(uint32_t epoch) const = 0;
    /** Whether the lock binds the block built on pindexPrev; true where the rule has no say */
    virtual bool Binds(const InstantSendLock& lock, const CBlockIndex* pindexPrev) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main) = 0;
    /**
     * The epochs a masternode may sign the transaction under when the next block is built on tip:
     * nullopt where the rule has no say, empty where the transaction is signed under no epoch now.
     * Must be a function of the tip and the transaction alone, so that every masternode picks the
     * same one.
     */
    virtual std::optional<std::vector<EpochCandidate>> SignEpochs(const CTransaction& tx, const CBlockIndex* tip) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return std::nullopt;
    }
    /** The era of the locks signed when the next block is built on tip, 0 or 1: event rules put it in their epochs (EPOCH_ERA_FLAG) */
    virtual uint8_t Era(const CBlockIndex* tip) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main) { return 0; }
    /**
     * Whether, when the next block is built on tip, a quorum may sign a lock of this epoch, of
     * whichever rule: what this rule asks of every lock it lets bind. A candidate of any rule is
     * signed only by a quorum every rule lets sign it.
     */
    virtual bool QuorumMaySign(uint32_t epoch, const llmq::CQuorum& quorum, const CBlockIndex* tip) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return true;
    }
};

/** The registered rules, and their views at the last tip and ChainLock */
class LockRules
{
public:
    using DisregardLock = std::function<bool(const InstantSendLock&)>;

    /**
     * Before the node starts processing locks. Every epoch rule comes with its forget rule, whose
     * views count while the epoch rule can give epochs: a view's BindsNext must be the rule's Binds
     * at the tip, and its LiveEpochs every epoch the rule may sign under.
     */
    void Register(std::shared_ptr<const LockEpochRule> rule, std::shared_ptr<const ForgetRule> forget)
        EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Whether any rule can give a lock an epoch other than 0 on this chain: if not, everything is develop's */
    bool EpochsPossible() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Whether a lock of this epoch is accepted: 0 always, any other where a rule admits it */
    bool Admits(uint32_t epoch) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Whether the lock binds the block built on pindexPrev: every rule agrees */
    bool Binds(const InstantSendLock& lock, const CBlockIndex* pindexPrev) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_mutex);
    /** The locks that bind nothing in the block built on pindexPrev, or an empty function where every lock binds (cs_main held while it is called) */
    DisregardLock BindsNothingAfter(const CBlockIndex* pindexPrev) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_mutex);
    /**
     * The candidates of every rule that has a say: the event epochs, where a rule gives one, else
     * the fixed ones and then epoch 0, each in the order of its number; epoch 0 alone where no rule
     * has a say; none where a rule says the transaction is signed under no epoch now. Each is signed
     * only by a quorum every rule lets sign it: a transaction a rule gives an event epoch waits for
     * one of that epoch. The order in which rules were registered does not matter.
     */
    std::vector<EpochCandidate> SignEpochs(const CTransaction& tx, const CBlockIndex* tip) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_mutex);
    /** The era of the locks signed when the next block is built on tip: 1 where any rule says so, else 0 */
    uint8_t Era(const CBlockIndex* tip) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_mutex);

    /** Makes the views anew; whether what a masternode may sign could have changed */
    bool Refresh(const CBlockIndex* tip, const CBlockIndex* best_chainlocked) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_mutex);
    bool Forgotten(const InstantSendLock& lock) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool BindsNext(const InstantSendLock& lock) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool EpochForgotten(uint32_t epoch) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Whether the lock settles its transaction for a ChainLock: every view agrees (ForgetView::SettlesForChainLock) */
    bool SettlesForChainLock(const InstantSendLock& lock) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Whether the stored locks are to be scanned for forgotten ones: a view may forget a lock, and what views forget changed since the last scan */
    bool TakeForgetScan() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** The epochs whose votes count that can be listed: 0 unless it is forgotten, and the fixed ones of the views */
    std::vector<uint32_t> LiveEpochs() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Whether a vote in the epoch still counts: 0 unless it is forgotten, any other where a view says so */
    bool EpochLive(uint32_t epoch) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    struct Registered {
        std::shared_ptr<const LockEpochRule> rule;
        std::shared_ptr<const ForgetRule> forget;
    };
    std::vector<Registered> GetRules() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    std::vector<std::shared_ptr<const ForgetView>> GetViews() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    mutable Mutex m_mutex;
    std::vector<Registered> m_rules GUARDED_BY(m_mutex);
    std::vector<std::shared_ptr<const ForgetView>> m_views GUARDED_BY(m_mutex);
    std::vector<uint256> m_signing_states GUARDED_BY(m_mutex);
    std::optional<std::vector<std::optional<uint256>>> m_scanned_forget_states GUARDED_BY(m_mutex);
};
} // namespace instantsend

#endif // BITCOIN_INSTANTSEND_EPOCHS_H
