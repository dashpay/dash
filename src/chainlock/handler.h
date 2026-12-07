// Copyright (c) 2019-2025 The Dash Core developers
// Distributed under the MIT/X11 software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CHAINLOCK_HANDLER_H
#define BITCOIN_CHAINLOCK_HANDLER_H

#include <limitedmap.h>
#include <net_types.h>
#include <primitives/transaction.h>
#include <protocol.h>
#include <saltedhasher.h>
#include <sync.h>
#include <util/time.h>
#include <validationinterface.h>

#include <gsl/pointers.h>

#include <atomic>
#include <cassert>
#include <chrono>
#include <map>
#include <memory>
#include <thread>

class CBlock;
class CBlockIndex;
class CMasternodeSync;
class ChainstateManager;
class CScheduler;
class CTxMemPool;
struct MessageProcessingResult;

namespace llmq {
class CQuorumManager;
} // namespace llmq

namespace chainlock {
class Chainlocks;
struct ChainLockSig;

class ChainlockHandler final : public CValidationInterface
{
private:
    chainlock::Chainlocks& m_chainlocks;

    ChainstateManager& m_chainman;
    CTxMemPool& mempool;
    const CMasternodeSync& m_mn_sync;
    std::unique_ptr<CScheduler> scheduler;
    std::unique_ptr<std::thread> scheduler_thread;

    mutable Mutex cs;
    std::atomic<bool> tryLockChainTipScheduled{false};
    std::atomic<bool> isEnabled{false};

    static constexpr size_t SEEN_CHAINLOCKS_CUTOFF_SIZE{1024};
    static constexpr size_t SEEN_CHAINLOCKS_MAX_SIZE{2 * SEEN_CHAINLOCKS_CUTOFF_SIZE};

    const CBlockIndex* lastNotifyChainLockBlockIndex GUARDED_BY(cs){nullptr};
    Uint256HashMap<std::chrono::seconds> txFirstSeenTime GUARDED_BY(cs);

    unordered_limitedmap<uint256, std::chrono::seconds, StaticSaltedHasher> seenChainLocks GUARDED_BY(cs);

    CleanupThrottler<NodeClock> cleanupThrottler;

public:
    ChainlockHandler() = delete;
    ChainlockHandler(const ChainlockHandler&) = delete;
    ChainlockHandler& operator=(const ChainlockHandler&) = delete;
    explicit ChainlockHandler(chainlock::Chainlocks& chainlocks, ChainstateManager& chainman, CTxMemPool& _mempool,
                              const CMasternodeSync& mn_sync);
    ~ChainlockHandler();

    void Start();
    void Stop();

    bool AlreadyHave(const CInv& inv) const EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void UpdateTxFirstSeenMap(const Uint256HashSet& tx, const int64_t& time) EXCLUSIVE_LOCKS_REQUIRED(!cs);
    size_t SeenChainLockCacheSizeForTesting() const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    /** At start: takes the best ChainLock that the tip's coinbase carries, as if received (before anything asks for the best ChainLock) */
    void RestoreBestChainLock(const llmq::CQuorumManager& qman) EXCLUSIVE_LOCKS_REQUIRED(!cs);
    [[nodiscard]] MessageProcessingResult ProcessCoinbaseChainLock(const CBlock& block, const CBlockIndex* pindex,
                                                                   const llmq::CQuorumManager& qman)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    //! @param[out] signature_refused Set if the signature was verified against a quorum and refused: not
    //!             where this node has no quorum for the height, which a node that is behind has not
    [[nodiscard]] MessageProcessingResult ProcessNewChainLock(NodeId from, const chainlock::ChainLockSig& clsig,
                                                              const llmq::CQuorumManager& qman, const uint256& hash,
                                                              bool* signature_refused = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

public:
    void CheckActiveState() EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void EnforceBestChainLock() EXCLUSIVE_LOCKS_REQUIRED(!cs);

    bool IsTxSafeForMining(const uint256& txid) const EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void CleanupFromSigner(const std::vector<std::shared_ptr<Uint256HashSet>>& cleanup_txes) EXCLUSIVE_LOCKS_REQUIRED(!cs);

protected:
    // CValidationInterface
    void AcceptedBlockHeader(const CBlockIndex* pindexNew) override EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs);
    void TransactionAddedToMempool(const CTransactionRef& tx, int64_t nAcceptTime, uint64_t mempool_sequence) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

    void BlockConnected(ChainstateRole role, const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindex) override
        EXCLUSIVE_LOCKS_REQUIRED(!cs);

private:
    void Cleanup() EXCLUSIVE_LOCKS_REQUIRED(!cs);
};
} // namespace chainlock

#endif // BITCOIN_CHAINLOCK_HANDLER_H
