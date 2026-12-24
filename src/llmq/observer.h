// Copyright (c) 2025-2026 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_LLMQ_OBSERVER_H
#define BITCOIN_LLMQ_OBSERVER_H

#include <llmq/quorumsman.h>

#include <validationinterface.h>

#include <span.h>

#include <memory>

class ChainstateManager;

class CBLSWorker;
class CDeterministicMNManager;
class CSporkManager;
namespace llmq {
class CDKGDebugManager;
class CDKGSessionManager;
class CQuorumSnapshotManager;
} // namespace llmq
namespace util {
struct DbWrapperParams;
} // namespace util

namespace llmq {
struct ObserverContext final : public QuorumRole, public CValidationInterface {
private:
    CBLSWorker& m_bls_worker;

public:
    ObserverContext() = delete;
    ObserverContext(const ObserverContext&) = delete;
    ObserverContext& operator=(const ObserverContext&) = delete;
    ObserverContext(CBLSWorker& bls_worker, CDeterministicMNManager& dmnman, llmq::CQuorumManager& qman,
                    llmq::CQuorumSnapshotManager& qsnapman, const ChainstateManager& chainman,
                    const CSporkManager& sporkman, const util::DbWrapperParams& db_params);
    ~ObserverContext() override;

    // QuorumRole
    // Watch-only nodes are not masternodes
    bool IsMasternode() const override { return false; }
    // We are only initialized if watch-only mode is enabled
    bool IsWatching() const override { return true; }
    bool SetQuorumSecretKeyShare(CQuorum& quorum, Span<CBLSSecretKey> skContributions) const override { return false; }
    BLSVerificationVectorPtr BuildQuorumVerificationVector(Span<BLSVerificationVectorPtr> vvecs) const override;
protected:
    // CValidationInterface
    void InitializeCurrentBlockTip(const CBlockIndex* tip, bool ibd) override;
    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload) override;

public:
    const std::unique_ptr<llmq::CDKGDebugManager> dkgdbgman;
    const std::unique_ptr<llmq::CDKGSessionManager> qdkgsman;
};
} // namespace llmq

#endif // BITCOIN_LLMQ_OBSERVER_H
