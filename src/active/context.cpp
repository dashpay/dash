// Copyright (c) 2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <active/context.h>

#include <active/masternode.h>
#include <bls/bls_worker.h>
#include <chain.h>
#include <chainlock/signing.h>
#include <cxxtimer.hpp>
#include <governance/signing.h>
#include <gsl/pointers.h>
#include <instantsend/signing.h>
#include <llmq/commitment.h>
#include <llmq/debug.h>
#include <llmq/dkgsessionmgr.h>
#include <llmq/ehf_signals.h>
#include <llmq/options_args.h>
#include <llmq/quorums.h>
#include <llmq/quorumsman.h>
#include <llmq/signing_shares.h>
#include <logging.h>
#include <span.h>
#include <spork.h>
#include <uint256.h>
#include <util/check.h>
#include <util/helpers.h>
#include <util/std23.h>
#include <util/thread.h>
#include <validation.h>
#include <validationinterface.h>

#include <utility>

class CBLSSecretKey;
class CDeterministicMNManager;
namespace llmq {
class CQuorumSnapshotManager;
} // namespace llmq

ActiveContext::ActiveContext(ChainstateManager& chainman, CConnman& connman,
                             CDeterministicMNManager& dmnman, CGovernanceManager& govman, CMNHFManager& mnhfman,
                             governance::SuperblockManager& superblocks, CSporkManager& sporkman,
                             const chainlock::Chainlocks& chainlocks, CTxMemPool& mempool,
                             chainlock::ChainlockHandler& clhandler, llmq::CInstantSendManager& isman,
                             llmq::CQuorumManager& qman, llmq::CQuorumSnapshotManager& qsnapman,
                             llmq::CSigningManager& sigman, const CMasternodeSync& mn_sync,
                             const CBLSSecretKey& operator_sk, const util::DbWrapperParams& db_params, bool quorums_watch) :
    llmq::QuorumRole{qman},
    m_quorums_watch{quorums_watch},
    m_signals{chainman.m_options.signals},
    bls_worker{std::make_unique<CBLSWorker>()},
    nodeman{std::make_unique<CActiveMasternodeManager>(connman, dmnman, operator_sk)},
    dkgdbgman{std::make_unique<llmq::CDKGDebugManager>(dmnman, qsnapman, chainman)},
    qdkgsman{std::make_unique<llmq::CDKGSessionManager>(dmnman, qsnapman, chainman, sporkman, db_params)},
    shareman{std::make_unique<llmq::CSigSharesManager>(connman, chainman, sigman, *nodeman, qman, sporkman)},
    gov_signer{std::make_unique<GovernanceSigner>(dmnman, govman, superblocks, *nodeman, chainman, mn_sync)},
    ehf_sighandler{std::make_unique<llmq::CEHFSignalsHandler>(chainman, mnhfman, sigman, *shareman, qman)},
    cl_signer{std::make_unique<chainlock::ChainLockSigner>(chainman, chainlocks, clhandler, isman,
                                                           qman, sigman, *shareman, mn_sync)},
    is_signer{std::make_unique<instantsend::InstantSendSigner>(chainman, chainlocks, isman, sigman,
                                                               *shareman, qman, sporkman, mempool, mn_sync)}
{
    bls_worker->Start(llmq::DEFAULT_WORKER_COUNT);
    m_cache_thread = std::thread(&util::TraceThread, "q-cache", [this] { CacheWarmingThreadMain(); });
}

ActiveContext::~ActiveContext()
{
    if (m_cache_thread.joinable()) {
        WITH_LOCK(m_cache_cs, m_cache_stop = true);
        m_cache_cv.notify_all();
        m_cache_thread.join();
    }
}

void ActiveContext::Start()
{
    cl_signer->Start();
    cl_signer->RegisterRecoveryInterface();
    is_signer->RegisterRecoveryInterface();
    shareman->RegisterRecoveryInterface();

    if (m_signals) m_signals->RegisterValidationInterface(cl_signer.get());
}

void ActiveContext::Stop()
{
    if (m_signals) m_signals->UnregisterValidationInterface(cl_signer.get());

    shareman->UnregisterRecoveryInterface();
    is_signer->UnregisterRecoveryInterface();
    cl_signer->UnregisterRecoveryInterface();
    cl_signer->Stop();
}

CCoinJoinServer& ActiveContext::GetCJServer() const
{
    return *Assert(m_cj_server);
}

void ActiveContext::SetCJServer(gsl::not_null<CCoinJoinServer*> cj_server)
{
    // Prohibit double initialization
    assert(m_cj_server == nullptr);
    m_cj_server = cj_server;
}

void ActiveContext::InitializeCurrentBlockTip(const CBlockIndex* tip, bool ibd)
{
    UpdatedBlockTip(tip, nullptr, ibd);
}

void ActiveContext::UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork, bool fInitialDownload)
{
    if (fInitialDownload || pindexNew == pindexFork) // In IBD or blocks were disconnected without any new ones
        return;

    nodeman->UpdatedBlockTip(pindexNew, pindexFork, fInitialDownload);
    ehf_sighandler->UpdatedBlockTip(pindexNew);
    gov_signer->UpdatedBlockTip(pindexNew);
    qdkgsman->UpdatedBlockTip(pindexNew, fInitialDownload);
}

bool ActiveContext::IsMasternode() const
{
    // We are only initialized if masternode mode is enabled
    return true;
}

bool ActiveContext::IsWatching() const
{
    // Watch-only mode can co-exist with masternode mode
    return m_quorums_watch;
}

uint256 ActiveContext::GetProTxHash() const
{
    return nodeman->GetProTxHash();
}

bool ActiveContext::SetQuorumSecretKeyShare(llmq::CQuorum& quorum, Span<CBLSSecretKey> skContributions) const
{
    return quorum.SetSecretKeyShare(bls_worker->AggregateSecretKeys(skContributions), nodeman->GetProTxHash());
}

BLSVerificationVectorPtr ActiveContext::BuildQuorumVerificationVector(Span<BLSVerificationVectorPtr> vvecs) const
{
    return bls_worker->BuildQuorumVerificationVector(vvecs);
}

void ActiveContext::QueueQuorumForWarming(llmq::CQuorumCPtr pQuorum) const
{
    WITH_LOCK(m_cache_cs, m_cache_queue.push_back(std::move(pQuorum)));
    m_cache_cv.notify_one();
}

void ActiveContext::CacheWarmingThreadMain() const
{
    while (!m_cache_stop) {
        llmq::CQuorumCPtr pQuorum;
        {
            WAIT_LOCK(m_cache_cs, lock);
            while (!m_cache_stop && m_cache_queue.empty()) {
                m_cache_cv.wait(lock);
            }
            if (m_cache_stop) break;
            pQuorum = std::move(m_cache_queue.front());
            m_cache_queue.pop_front();
        }

        cxxtimer::Timer t(true);
        LogPrint(BCLog::LLMQ, "CQuorumManager::%s -- type=%d height=%d hash=%s start\n", __func__,
                 std23::to_underlying(pQuorum->params.type), pQuorum->m_quorum_base_block_index->nHeight,
                 pQuorum->m_quorum_base_block_index->GetBlockHash().ToString());

        // when then later some other thread tries to get keys, it will be much faster
        for (const auto i : util::irange(pQuorum->members.size())) {
            if (m_cache_stop) {
                break;
            }
            if (pQuorum->qc->validMembers[i]) {
                pQuorum->GetPubKeyShare(i);
            }
        }

        LogPrint(BCLog::LLMQ, "CQuorumManager::%s -- type=%d height=%d hash=%s done. time=%d\n", __func__,
                 std23::to_underlying(pQuorum->params.type), pQuorum->m_quorum_base_block_index->nHeight,
                 pQuorum->m_quorum_base_block_index->GetBlockHash().ToString(), t.count());
    }
}
