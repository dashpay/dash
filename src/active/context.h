// Copyright (c) 2025-2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_ACTIVE_CONTEXT_H
#define BITCOIN_ACTIVE_CONTEXT_H

#include <llmq/quorumsman.h>
#include <sync.h>

#include <validationinterface.h>

#include <atomic>
#include <condition_variable>
#include <deque>
#include <memory>
#include <thread>

class CBLSSecretKey;
class CDeterministicMNManager;
class ChainstateManager;
namespace gsl {
template <class T>
class not_null;
} // namespace gsl
namespace llmq {
class CDKGSessionManager;
} // namespace llmq
namespace llmq {
class CQuorumSnapshotManager;
} // namespace llmq

class CActiveMasternodeManager;
class CBLSWorker;
class CCoinJoinServer;
class CConnman;
class CGovernanceManager;
class CMasternodeSync;
class CMNHFManager;
class CSporkManager;
class CTxMemPool;
class GovernanceSigner;
namespace chainlock {
class Chainlocks;
class ChainlockHandler;
class ChainLockSigner;
} // namespace chainlock
namespace governance {
class SuperblockManager;
} // namespace governance
namespace instantsend {
class InstantSendSigner;
} // namespace instantsend
namespace llmq {
class CDKGDebugManager;
class CEHFSignalsHandler;
class CInstantSendManager;
class CSigningManager;
class CSigSharesManager;
} // namespace llmq
namespace util {
struct DbWrapperParams;
} // namespace util

struct ActiveContext final : public llmq::QuorumRole, public CValidationInterface {
private:
    CBLSWorker& m_bls_worker;
    const bool m_quorums_watch{false};
    ValidationSignals* const m_signals;

public:
    ActiveContext() = delete;
    ActiveContext(const ActiveContext&) = delete;
    ActiveContext& operator=(const ActiveContext&) = delete;
    explicit ActiveContext(CBLSWorker& bls_worker, ChainstateManager& chainman, CConnman& connman,
                           CDeterministicMNManager& dmnman, CGovernanceManager& govman, CMNHFManager& mnhfman,
                           governance::SuperblockManager& superblocks, CSporkManager& sporkman,
                           const chainlock::Chainlocks& chainlocks, CTxMemPool& mempool,
                           chainlock::ChainlockHandler& clhandler, llmq::CInstantSendManager& isman,
                           llmq::CQuorumManager& qman, llmq::CQuorumSnapshotManager& qsnapman,
                           llmq::CSigningManager& sigman, const CMasternodeSync& mn_sync,
                           const CBLSSecretKey& operator_sk, const util::DbWrapperParams& db_params, bool quorums_watch);
    ~ActiveContext() override;

    void Start();
    void Stop();

    CCoinJoinServer& GetCJServer() const;
    void SetCJServer(gsl::not_null<CCoinJoinServer*> cj_server);

    // QuorumRole
    bool IsMasternode() const override;
    bool IsWatching() const override;
    uint256 GetProTxHash() const override;
    bool SetQuorumSecretKeyShare(llmq::CQuorum& quorum, Span<CBLSSecretKey> skContributions) const override;
    BLSVerificationVectorPtr BuildQuorumVerificationVector(Span<BLSVerificationVectorPtr> vvecs) const override;
    void QueueQuorumForWarming(llmq::CQuorumCPtr pQuorum) const override EXCLUSIVE_LOCKS_REQUIRED(!m_cache_cs);

protected:
    // CValidationInterface
    void InitializeCurrentBlockTip(const CBlockIndex* tip, bool ibd) override;
    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload) override;

public:
    /*
     * Entities that are only utilized when masternode mode is enabled
     * and are accessible in their own right
     */
    const std::unique_ptr<CActiveMasternodeManager> nodeman;
    const std::unique_ptr<llmq::CDKGDebugManager> dkgdbgman;
    const std::unique_ptr<llmq::CDKGSessionManager> qdkgsman;
    const std::unique_ptr<llmq::CSigSharesManager> shareman;

private:
    const std::unique_ptr<GovernanceSigner> gov_signer;
    const std::unique_ptr<llmq::CEHFSignalsHandler> ehf_sighandler;
    const std::unique_ptr<chainlock::ChainLockSigner> cl_signer;

    // Recovery of public key shares is very slow, so a background thread pre-populates the caches of new quorums,
    // which signature share verification reads
    mutable Mutex m_cache_cs;
    mutable std::condition_variable m_cache_cv;
    mutable std::deque<llmq::CQuorumCPtr> m_cache_queue GUARDED_BY(m_cache_cs);
    mutable std::atomic<bool> m_cache_stop{false};
    mutable std::thread m_cache_thread;

    void CacheWarmingThreadMain() const EXCLUSIVE_LOCKS_REQUIRED(!m_cache_cs);

public:
    const std::unique_ptr<instantsend::InstantSendSigner> is_signer;

    /** Owned by PeerManager, use GetCJServer() */
    CCoinJoinServer* m_cj_server{nullptr};
};

#endif // BITCOIN_ACTIVE_CONTEXT_H
