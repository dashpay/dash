// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_INSTANTSEND_NET_INSTANTSEND_H
#define BITCOIN_INSTANTSEND_NET_INSTANTSEND_H

#include <llmq/types.h>
#include <net.h>
#include <net_processing.h>
#include <primitives/transaction.h>
#include <saltedhasher.h>
#include <uint256.h>
#include <util/threadinterrupt.h>
#include <validationinterface.h>

#include <atomic>
#include <memory>
#include <optional>
#include <stdint.h>
#include <string>
#include <thread>
#include <vector>

class CBlockIndex;
class Chainstate;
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
} // namespace llmq

class NetInstantSend final : public NetHandler, public CValidationInterface
{
public:
    NetInstantSend(PeerManagerInternal* peer_manager, llmq::CInstantSendManager& is_manager,
                   instantsend::InstantSendSigner* signer, llmq::CSigningManager& sigman,
                   const chainlock::Chainlocks& chainlocks, const ChainstateManager& chainman, CTxMemPool& mempool,
                   const CMasternodeSync& mn_sync) :
        NetHandler(peer_manager),
        m_is_manager{is_manager},
        m_signer{signer},
        m_sigman{sigman},
        m_chainlocks{chainlocks},
        m_chainman{chainman},
        m_mempool{mempool},
        m_mn_sync{mn_sync}
    {
        workInterrupt.reset();
    }
    void ProcessMessage(CNode& pfrom, const std::string& msg_type, DataStream& vRecv) override;
    bool AlreadyHave(const CInv& inv) override;

    void Start() override;
    void Stop() override;
    void Interrupt() override { workInterrupt(); };

    void WorkThreadMain();

protected:
    // -- CValidationInterface
    void SynchronousUpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork,
                                    bool fInitialDownload) override;
    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload) override;
    void TransactionAddedToMempool(const NewMempoolTransactionInfo& tx_info, int64_t, uint64_t mempool_sequence) override;
    void TransactionRemovedFromMempool(const CTransactionRef& ptx, MemPoolRemovalReason reason,
                                       uint64_t mempool_sequence) override;
    void BlockConnected(ChainstateRole role, const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex) override;
    void BlockDisconnected(const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexDisconnected) override;
    void NotifyChainLock(const CBlockIndex* pindex, const std::shared_ptr<const chainlock::ChainLockSig>& clsig) override;

private:
    struct BatchVerificationData;
    struct DeferredConflictCheck {
        const CBlockIndex* tip{nullptr};
        uint256 islock_hash;
    };

    bool ValidateIncomingISLock(const instantsend::InstantSendLock& islock, NodeId node_id);
    std::optional<int> ResolveCycleHeight(const uint256& cycle_hash);
    bool ValidateDeterministicCycleHeight(int cycle_height, const Consensus::LLMQParams& llmq_params, NodeId node_id);
    //! The quorums that llmq::IsQuorumReplaced() judges a lock's quorum against: those mined at or below the highest
    //! ChainLocked block. No honest member signs with a quorum they replaced, and no block the node can still connect
    //! is at or below that block. Empty before pqai is active for the block after it, or while the node cannot tell.
    std::vector<llmq::CQuorumCPtr> NewestChainLockedQuorums(const Chainstate& chainstate,
                                                            const Consensus::LLMQParams& llmq_params);

    std::unique_ptr<BatchVerificationData> BuildVerificationBatch(const Consensus::LLMQParams& llmq_params,
                                                                  int signOffset, bool ban,
                                                                  const std::vector<instantsend::PendingISLockEntry>& pend);
    Uint256HashSet ApplyVerificationResults(
        const Consensus::LLMQParams& llmq_params, bool ban,
        BatchVerificationData& data,
        const std::vector<instantsend::PendingISLockEntry>& pend);

    void ProcessPendingISLocks(std::vector<instantsend::PendingISLockEntry>&& locks_to_process);
    void ProcessInstantSendLock(NodeId from, const uint256& hash, const instantsend::InstantSendLockPtr& islock);
    void RemoveMempoolConflictsForLock(const uint256& hash, const instantsend::InstantSendLock& islock);

    Uint256HashSet ProcessPendingInstantSendLocks(
        const Consensus::LLMQParams& llmq_params, int signOffset, bool ban,
        const std::vector<instantsend::PendingISLockEntry>& pend);

    //! Returns false if the caller must not go on with the lock: it was
    //! discarded, or the node is shutting down.
    [[nodiscard]] bool ResolveBlockConflicts(const uint256& islockHash, const instantsend::InstantSendLock& islock);
    void ResolveDeferredBlockConflicts();

    void TruncateRecoveredSigsForInputs(const instantsend::InstantSendLock& islock);

    void HandleFullyConfirmedBlock(const CBlockIndex* pindex);
    void ClearConflicting(const Uint256HashMap<CTransactionRef>& to_delete);

    llmq::CInstantSendManager& m_is_manager;
    instantsend::InstantSendSigner* m_signer; // non-null only for masternode
    llmq::CSigningManager& m_sigman;
    const chainlock::Chainlocks& m_chainlocks;
    const ChainstateManager& m_chainman;
    CTxMemPool& m_mempool;
    const CMasternodeSync& m_mn_sync;

    // Mined transactions are recorded from BlockConnected, which runs after the block is connected.
    // A lock processed before the tip it saw was notified is checked for conflicts once it has been.
    std::atomic<const CBlockIndex*> m_notified_tip{nullptr};
    std::vector<DeferredConflictCheck> m_deferred_conflict_checks; // worker thread only

    //! The block that the ChainLock in the coinbase of `tip` locks, so that the coinbase is read once per tip
    struct CoinbaseLocked {
        const CBlockIndex* tip{nullptr};
        const CBlockIndex* block{nullptr};
    };
    CoinbaseLocked m_coinbase_locked; // worker thread only

    std::thread workThread;
    CThreadInterrupt workInterrupt;
};

#endif // BITCOIN_INSTANTSEND_NET_INSTANTSEND_H
