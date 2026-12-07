// Copyright (c) 2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_LOCKRULES_H
#define BITCOIN_INSTANTSEND_LOCKRULES_H

#include <instantsend/lock.h>
#include <kernel/cs_main.h>
#include <sync.h>
#include <threadsafety.h>
#include <uint256.h>

#include <functional>
#include <memory>
#include <optional>
#include <vector>

class CBlockIndex;

/**
 * The rules under which a stored InstantSend lock may stop binding. With no rule registered, or
 * none that can apply on this chain, every answer here is develop's: every lock binds, and none is
 * forgotten.
 *
 * Nothing a rule answers may depend on the order in which this node received locks, blocks and
 * ChainLocks: a rule sees the chain, the best ChainLock and the lock, and nothing else. A rule is
 * called with no lock of this file held, from any thread, at times with cs_main and the mempool's
 * lock held: it takes neither, nor any lock taken after them.
 *
 * A forgotten lock is deleted by itself, never with the locks that build on it: those bind by
 * their own standing. A lock that a ChainLocked block overrides goes with every lock that builds
 * on it, as on develop.
 */
namespace instantsend {

/** What a rule decided at one tip and ChainLock: asked without chain access */
class LockView
{
public:
    virtual ~LockView() = default;
    /**
     * Whether the lock is forgotten: it binds nothing on every chain that extends the best ChainLock
     * (LockRule::Binds is false for it there). A forgotten lock counts as absent and is deleted.
     */
    virtual bool Forgotten(const InstantSendLock& lock) const = 0;
    /** Whether the lock binds the block built on the tip: LockRule::Binds at the tip, always */
    virtual bool BindsNext(const InstantSendLock& lock) const = 0;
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

/** Which locks bind which block, and what is forgotten at a tip and ChainLock */
class LockRule
{
public:
    virtual ~LockRule() = default;
    /** Whether this rule can apply on this chain (its deployment can activate). Asked without chain access. */
    virtual bool CanApply() const = 0;
    /** Whether the lock binds the block built on pindexPrev; true where the rule has no say */
    virtual bool Binds(const InstantSendLock& lock, const CBlockIndex* pindexPrev) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main) = 0;
    /**
     * The rule's view at the tip; best_chainlocked is the best ChainLocked block if it is in the
     * active chain, else nullptr. Its BindsNext must be Binds at the tip.
     */
    virtual std::unique_ptr<const LockView> MakeView(const CBlockIndex* tip, const CBlockIndex* best_chainlocked) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main) = 0;
};

/** The registered rules, and their views at the last tip and ChainLock */
class LockRules
{
public:
    using DisregardLock = std::function<bool(const InstantSendLock&)>;

    /** Any time: the stored locks are scanned again at the next view (CInstantSendManager::RulesChanged) */
    void Register(std::shared_ptr<const LockRule> rule) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    /** Whether any rule can apply on this chain: if not, everything is develop's */
    bool CanApply() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Whether the lock binds the block built on pindexPrev: every rule agrees */
    bool Binds(const InstantSendLock& lock, const CBlockIndex* pindexPrev) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_mutex);
    /** The locks that bind nothing in the block built on pindexPrev, or an empty function where every lock binds (cs_main held while it is called) */
    DisregardLock BindsNothingAfter(const CBlockIndex* pindexPrev) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_mutex);

    /** Makes the views anew */
    void Refresh(const CBlockIndex* tip, const CBlockIndex* best_chainlocked) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_mutex);
    bool Forgotten(const InstantSendLock& lock) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    bool BindsNext(const InstantSendLock& lock) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Whether the lock settles its transaction for a ChainLock: every view agrees (LockView::SettlesForChainLock) */
    bool SettlesForChainLock(const InstantSendLock& lock) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    /** Whether the stored locks are to be scanned for forgotten ones: a view may forget a lock, and what views forget changed since the last scan */
    bool TakeForgetScan() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    std::vector<std::shared_ptr<const LockRule>> GetRules() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    std::vector<std::shared_ptr<const LockView>> GetViews() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    mutable Mutex m_mutex;
    std::vector<std::shared_ptr<const LockRule>> m_rules GUARDED_BY(m_mutex);
    std::vector<std::shared_ptr<const LockView>> m_views GUARDED_BY(m_mutex);
    std::optional<std::vector<std::optional<uint256>>> m_scanned_forget_states GUARDED_BY(m_mutex);
};
} // namespace instantsend

#endif // BITCOIN_INSTANTSEND_LOCKRULES_H
