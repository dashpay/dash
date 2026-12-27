// Copyright (c) 2018-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_ACTIVE_DKGSESSIONHANDLER_H
#define BITCOIN_ACTIVE_DKGSESSIONHANDLER_H

#include <llmq/dkgsessionhandler.h>
#include <sync.h>
#include <uint256.h>

#include <atomic>
#include <exception>
#include <functional>
#include <memory>
#include <optional>
#include <utility>

namespace gsl {
template <class T>
class not_null;
} // namespace gsl

class CActiveMasternodeManager;
class CBLSWorker;
class CBlockIndex;
class ChainstateManager;
class CDeterministicMNManager;
class CMasternodeMetaMan;
class CSporkManager;
struct BLS12_381;
namespace Consensus {
struct LLMQParams;
} // namespace Consensus
namespace llmq {
template <typename Curve>
class DKGSession;
using CDKGSession = DKGSession<BLS12_381>;
class CDKGDebugManager;
class CDKGSessionManager;
class CQuorumBlockProcessor;
class CQuorumSnapshotManager;
} // namespace llmq

namespace llmq {
//! Thrown by Wait*, Sleep* and HandlePhase to bail out of the current DKG round.
class AbortPhaseException : public std::exception
{
};

class ActiveDKGSessionHandler final : public llmq::CDKGSessionHandler
{
    using StartPhaseFunc = std::function<void()>;
    using WhileWaitFunc = std::function<bool()>;

private:
    CBLSWorker& m_bls_worker;
    CDeterministicMNManager& m_dmnman;
    CMasternodeMetaMan& m_mn_metaman;
    llmq::CDKGDebugManager& m_dkgdbgman;
    llmq::CDKGSessionManager& m_qdkgsman;
    llmq::CQuorumBlockProcessor& m_qblockman;
    llmq::CQuorumSnapshotManager& m_qsnapman;
    const CActiveMasternodeManager& m_mn_activeman;
    const ChainstateManager& m_chainman;
    const CSporkManager& m_sporkman;
    const bool m_quorums_watch{false};
    const int quorumIndex;

private:
    std::atomic<bool> stopRequested{false};
    std::atomic<int> currentHeight{-1};
    mutable Mutex cs_session;
    std::shared_ptr<CDKGSession> curSession GUARDED_BY(cs_session);

    mutable Mutex cs_phase_qhash;
    QuorumPhase phase GUARDED_BY(cs_phase_qhash){QuorumPhase::Idle};
    uint256 quorumHash GUARDED_BY(cs_phase_qhash);

public:
    ActiveDKGSessionHandler() = delete;
    ActiveDKGSessionHandler(const ActiveDKGSessionHandler&) = delete;
    ActiveDKGSessionHandler& operator=(const ActiveDKGSessionHandler&) = delete;
    ActiveDKGSessionHandler(CBLSWorker& bls_worker, CDeterministicMNManager& dmnman, CMasternodeMetaMan& mn_metaman,
                            llmq::CDKGDebugManager& dkgdbgman, llmq::CDKGSessionManager& qdkgsman,
                            llmq::CQuorumBlockProcessor& qblockman, llmq::CQuorumSnapshotManager& qsnapman,
                            const CActiveMasternodeManager& mn_activeman, const ChainstateManager& chainman,
                            const CSporkManager& sporkman, const Consensus::LLMQParams& llmq_params, bool quorums_watch,
                            int quorums_idx);
    ~ActiveDKGSessionHandler() override;

public:
    //! CDKGSessionHandler
    bool GetContribution(const uint256& hash, CDKGContribution& ret) const override EXCLUSIVE_LOCKS_REQUIRED(!cs_session);
    bool GetComplaint(const uint256& hash, CDKGComplaint& ret) const override EXCLUSIVE_LOCKS_REQUIRED(!cs_session);
    bool GetJustification(const uint256& hash, CDKGJustification& ret) const override
        EXCLUSIVE_LOCKS_REQUIRED(!cs_session);
    bool GetPrematureCommitment(const uint256& hash, CDKGPrematureCommitment& ret) const override
        EXCLUSIVE_LOCKS_REQUIRED(!cs_session);
    QuorumPhase GetPhase() const override EXCLUSIVE_LOCKS_REQUIRED(!cs_phase_qhash);
    void UpdatedBlockTip(const CBlockIndex* pindexNew) override EXCLUSIVE_LOCKS_REQUIRED(!cs_phase_qhash);

    /*
     * Phase-thread interface, called by NetDKG. Wait/Sleep/HandlePhase throw
     * AbortPhaseException when stopRequested is set or when an unexpected
     * phase change is observed.
     */
    int QuorumIndex() const { return quorumIndex; }
    bool QuorumsWatch() const { return m_quorums_watch; }
    uint256 GetCurrentQuorumHash() const EXCLUSIVE_LOCKS_REQUIRED(!cs_phase_qhash);
    std::shared_ptr<CDKGSession> GetCurSession() const EXCLUSIVE_LOCKS_REQUIRED(!cs_session);

    void RequestStop() { stopRequested = true; }
    bool IsStopRequested() const { return stopRequested; }

    bool InitNewQuorum(gsl::not_null<const CBlockIndex*> pQuorumBaseBlockIndex) EXCLUSIVE_LOCKS_REQUIRED(!cs_session);

    /**
     * @param curPhase current QuorumPhase
     * @param nextPhase next QuorumPhase
     * @param expectedQuorumHash expected QuorumHash, defaults to null
     * @param shouldNotWait function that returns bool, defaults to function that returns false. If the function returns false, we will wait in the loop, if true, we don't wait
     */
    void WaitForNextPhase(
        std::optional<QuorumPhase> curPhase, QuorumPhase nextPhase, const uint256& expectedQuorumHash = uint256(),
        const WhileWaitFunc& shouldNotWait = [] { return false; }) const EXCLUSIVE_LOCKS_REQUIRED(!cs_phase_qhash);
    void WaitForNewQuorum(const uint256& oldQuorumHash) const EXCLUSIVE_LOCKS_REQUIRED(!cs_phase_qhash);
    void SleepBeforePhase(QuorumPhase curPhase, const uint256& expectedQuorumHash, double randomSleepFactor,
                          const WhileWaitFunc& runWhileWaiting) const
        EXCLUSIVE_LOCKS_REQUIRED(!cs_phase_qhash, !cs_session);
    void HandlePhase(QuorumPhase curPhase, QuorumPhase nextPhase, const uint256& expectedQuorumHash,
                     double randomSleepFactor, const StartPhaseFunc& startPhaseFunc,
                     const WhileWaitFunc& runWhileWaiting) EXCLUSIVE_LOCKS_REQUIRED(!cs_phase_qhash, !cs_session);

private:
    std::pair<QuorumPhase, uint256> GetPhaseAndQuorumHash() const EXCLUSIVE_LOCKS_REQUIRED(!cs_phase_qhash);
};

} // namespace llmq

#endif // BITCOIN_ACTIVE_DKGSESSIONHANDLER_H
