// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_NET_INSTANTSEND_H
#define BITCOIN_INSTANTSEND_NET_INSTANTSEND_H

#include <llmq/params.h>
#include <kernel/cs_main.h>
#include <net_processing.h>
#include <sync.h>
#include <util/threadinterrupt.h>
#include <validationinterface.h>

#include <functional>
#include <map>
#include <atomic>
#include <memory>
#include <optional>
#include <thread>
#include <vector>

class CBlockIndex;
class ChainstateManager;

namespace Consensus {
struct LLMQParams;
} // namespace Consensus

namespace chainlock {
class Chainlocks;
} // namespace chainlock

class CMasternodeSync;
class CTxMemPool;

namespace instantsend {
struct InstantSendLock;
using InstantSendLockPtr = std::shared_ptr<InstantSendLock>;
struct PendingISLockEntry;
class InstantSendSigner;
} // namespace instantsend
namespace llmq {
class CSigningManager;
class CInstantSendManager;
class CQuorumManager;
struct QuorumPosition;
} // namespace llmq

class NetInstantSend final : public NetHandler, public CValidationInterface
{
public:
    NetInstantSend(PeerManagerInternal* peer_manager, llmq::CInstantSendManager& is_manager,
                   instantsend::InstantSendSigner* signer, llmq::CSigningManager& sigman, llmq::CQuorumManager& qman,
                   const chainlock::Chainlocks& chainlocks, const ChainstateManager& chainman, CTxMemPool& mempool,
                   const CMasternodeSync& mn_sync) :
        NetHandler(peer_manager),
        m_is_manager{is_manager},
        m_signer{signer},
        m_sigman{sigman},
        m_qman(qman),
        m_chainlocks{chainlocks},
        m_chainman{chainman},
        m_mempool{mempool},
        m_mn_sync{mn_sync}
    {
        workInterrupt.reset();
    }
    void ProcessMessage(CNode& pfrom, const std::string& msg_type, DataStream& vRecv) override;

    void Start() override;
    void Stop() override;
    void Interrupt() override { workInterrupt(); };

    void WorkThreadMain() EXCLUSIVE_LOCKS_REQUIRED(!m_cl_floor_mutex, !m_held_mutex);

protected:
    // -- CValidationInterface
    void SynchronousUpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork,
                                    bool fInitialDownload) override;
    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);
    void TransactionAddedToMempool(const CTransactionRef&, int64_t, uint64_t mempool_sequence) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);
    void TransactionRemovedFromMempool(const CTransactionRef& ptx, MemPoolRemovalReason reason,
                                       uint64_t mempool_sequence) override;
    void BlockConnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);
    void BlockDisconnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexDisconnected) override;
    void NotifyChainLock(const CBlockIndex* pindex, const std::shared_ptr<const chainlock::ChainLockSig>& clsig) override
        EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);

private:
    struct BatchVerificationData;

    bool ValidateIncomingISLock(const instantsend::InstantSendLock& islock, NodeId node_id);
    std::optional<int> ResolveCycleHeight(const uint256& cycle_hash);
    bool ValidateDeterministicCycleHeight(int cycle_height, const Consensus::LLMQParams& llmq_params, NodeId node_id);
    const CBlockIndex* ChainLockedFloor() EXCLUSIVE_LOCKS_REQUIRED(!m_cl_floor_mutex);
    //! The quorums that llmq::IsQuorumReplaced() judges a lock's quorum against: those mined at or below the
    //! ChainLocked floor. No honest member signs with a quorum they replaced, and no block the node can still
    //! connect is at or below the floor. Empty while the node cannot tell.
    std::vector<llmq::QuorumPosition> QuorumsAtChainLockedFloor(const Consensus::LLMQParams& llmq_params)
        EXCLUSIVE_LOCKS_REQUIRED(!m_cl_floor_mutex);

    std::unique_ptr<BatchVerificationData> BuildVerificationBatch(const Consensus::LLMQParams& llmq_params,
                                                                  int signOffset, bool ban,
                                                                  const std::vector<instantsend::PendingISLockEntry>& pend)
        EXCLUSIVE_LOCKS_REQUIRED(!m_cl_floor_mutex);
    Uint256HashSet ApplyVerificationResults(
        const Consensus::LLMQParams& llmq_params, bool ban,
        BatchVerificationData& data,
        const std::vector<instantsend::PendingISLockEntry>& pend) EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);

    void ProcessPendingISLocks(std::vector<instantsend::PendingISLockEntry>&& locks_to_process)
        EXCLUSIVE_LOCKS_REQUIRED(!m_cl_floor_mutex);
    //! The locks signed by one quorum type
    void ProcessPendingISLocks(Consensus::LLMQType llmqType, std::vector<instantsend::PendingISLockEntry>&& locks_to_process)
        EXCLUSIVE_LOCKS_REQUIRED(!m_cl_floor_mutex);
    /** Whether the lock was stored (or waits for its transaction) */
    bool ProcessInstantSendLock(NodeId from, const uint256& hash, const instantsend::InstantSendLockPtr& islock);
    void RemoveMempoolConflictsForLock(const uint256& hash, const instantsend::InstantSendLock& islock);
    /** Forgets each stored lock that keeps `tx` from being locked and binds nothing under the best
     *  ChainLock (see instantsend::LockStanding) */
    void ForgetLocksThatBindNothingUnderChainLock(const CTransaction& tx) EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);

    Uint256HashSet ProcessPendingInstantSendLocks(const Consensus::LLMQParams& llmq_params, int signOffset, bool ban,
                                                  const std::vector<instantsend::PendingISLockEntry>& pend)
        EXCLUSIVE_LOCKS_REQUIRED(!m_cl_floor_mutex, !m_held_mutex);

    void ResolveBlockConflicts(const uint256& islockHash, const instantsend::InstantSendLock& islock);
    /**
     * Whether the lock binds nothing after the tip (ISLockBindsBlockAfter) and a ChainLock
     * covers the first block for which ECDSA is retired: then it can bind no block that this
     * node will connect, and is dropped when it comes.
     */
    bool IsDroppedOnArrival(const instantsend::InstantSendLock& islock) const;
    /**
     * Once a ChainLock covers the retirement of ECDSA, forgets the locks that came before and
     * bind nothing, and queues again the locks held back for them; once. Whether it did.
     */
    bool RemoveLocksThatBindNothing(const CBlockIndex* chainlocked) EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);
    /** Tells the manager which transactions in no block have a lock that binds nothing after the tip (CountsAsLocked). */
    void RefreshLocksThatBindNothing();

    void TruncateRecoveredSigsForInputs(const instantsend::InstantSendLock& islock);
    /** Of locks that were forgotten: the masternodes may lock what else spends their inputs.
     *  (One at a time: a vote it erases is checked to be for the forgotten transaction first.) */
    void ReleaseInputs(const std::vector<instantsend::InstantSendLockPtr>& forgotten) EXCLUSIVE_LOCKS_REQUIRED(m_held_mutex);
    /** At a ChainLock, or with ChainLocks off at the block nInstantSendKeepLock deep: forgets the
     *  locks a block spent past that bind nothing under it, and tries again what such locks held
     *  back */
    void ReleaseLocksAtFinalBlock() EXCLUSIVE_LOCKS_REQUIRED(!m_held_mutex);

    void HandleFullyConfirmedBlock(const CBlockIndex* pindex);
    void ClearConflicting(const Uint256HashMap<CTransactionRef>& to_delete);

    /** The rules' views anew, at the tip and the best ChainLock in the active chain */
    void RefreshEpochViews() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /** Forgotten locks go; if a masternode may now sign what it could not, it tries every transaction that counts as unlocked again */
    void AfterEpochViews();

    llmq::CInstantSendManager& m_is_manager;
    instantsend::InstantSendSigner* m_signer; // non-null only for masternode
    llmq::CSigningManager& m_sigman;
    llmq::CQuorumManager& m_qman;
    const chainlock::Chainlocks& m_chainlocks;
    const ChainstateManager& m_chainman;
    CTxMemPool& m_mempool;
    const CMasternodeSync& m_mn_sync;
    /**
     * One at a time: the check of a lock that arrives and the decision to hold it; the sweep at
     * the ChainLock over the retirement of ECDSA and the ChainLock's queuing of the locks held for
     * it; the releases of what was signed for forgotten locks. No lock that binds nothing is
     * written after the sweep, and no lock is held after the ChainLock that would have released it.
     */
    Mutex m_held_mutex;
    bool m_locks_that_bind_nothing_removed GUARDED_BY(m_held_mutex){false};
    //! Locks that bind once ECDSA is retired, held back while a stored lock that binds nothing then names one of their inputs
    std::map<uint256, std::pair<NodeId, instantsend::InstantSendLockPtr>> m_held_for_sweep GUARDED_BY(m_held_mutex);
    //! Locks held back while a stored lock that binds nothing at the tip (see instantsend::LockStanding) names one of their inputs
    std::map<uint256, std::pair<NodeId, instantsend::InstantSendLockPtr>> m_held_for_chainlock GUARDED_BY(m_held_mutex);
    //! Locks a connected block spent an input of otherwise, as it may where they bind nothing
    std::map<uint256, instantsend::InstantSendLockPtr> m_spent_past GUARDED_BY(m_held_mutex);

    //! The highest block of the active chain known to be final by a ChainLock: it never moves back while the active
    //! chain contains it, and until it exists it is seeded from the tip's coinbase ChainLock
    Mutex m_cl_floor_mutex;
    const CBlockIndex* m_cl_floor GUARDED_BY(m_cl_floor_mutex){nullptr};
    //! The tip whose coinbase ChainLock was last tried as the floor's seed: a seed is tried once per tip while there
    //! is no floor (before v20, or at a snapshot base whose block is not on disk, there is none to read)
    const CBlockIndex* m_cl_seed_tried GUARDED_BY(m_cl_floor_mutex){nullptr};

    std::atomic<bool> m_retry_signing{false};

    std::thread workThread;
    CThreadInterrupt workInterrupt;
};

#endif // BITCOIN_INSTANTSEND_NET_INSTANTSEND_H
